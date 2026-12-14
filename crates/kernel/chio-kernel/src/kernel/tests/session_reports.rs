//! Failure reports preserve receipt authority without inventing execution authority.

use super::*;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesError, KernelAuthoritiesSpec,
};
use chio_core::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, ToolOrigin, TrustLevel,
};
use chio_core_types::crypto::{AuthorityRole, RoleSigner};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) fn observation_kernel() -> TestResult<(ChioKernel, PublicKey)> {
    let config = make_config();
    let pin = config
        .authorities
        .slot_keys()
        .find(|(role, _)| *role == chio_core_types::crypto::AuthorityRole::Receipt)
        .map(|(_, key)| key.clone())
        .ok_or("missing configured Receipt role")?;
    Ok((make_kernel(config), pin))
}

pub(super) fn observation_snapshot(
    kernel: &ChioKernel,
    context: &OperationContext,
) -> TestResult<crate::session::SessionAnchorSnapshot> {
    Ok(kernel
        .session(&context.session_id)
        .ok_or("session missing")?
        .session_anchor_snapshot())
}

pub(super) fn assert_observation(
    receipt: &ChioReceipt,
    pin: &PublicKey,
    snapshot: &crate::session::SessionAnchorSnapshot,
    tenant: Option<&str>,
    event_name: &str,
) -> TestResult {
    assert_eq!(receipt.signer, pin.id());
    assert!(receipt.verify_signature(pin)?);
    assert!(receipt.subject.is_none());
    assert_eq!(receipt.receipt_kind, ReceiptKind::TraceObservation);
    assert_eq!(receipt.boundary_class, BoundaryClass::DetectOnly);
    assert_eq!(
        receipt.observation_outcome,
        Some(ObservationOutcome::Observed)
    );
    assert!(receipt.decision.is_none());
    assert!(!receipt.is_allowed());
    assert!(receipt.financial_budget_authority_metadata().is_none());
    assert_eq!(receipt.tenant_id.as_deref(), tenant);
    let event = &receipt.metadata.as_ref().ok_or("missing observation")?[event_name];
    assert_eq!(
        event["session_id"],
        serde_json::to_value(&snapshot.session_id)?
    );
    assert_eq!(event["agent_id"], serde_json::to_value(&snapshot.agent_id)?);
    assert_eq!(event["session_anchor_id"], snapshot.session_anchor.id());
    assert_eq!(event["auth_epoch"], snapshot.session_anchor.auth_epoch());
    Ok(())
}

pub(super) fn report_operation(
    kernel: &ChioKernel,
) -> TestResult<(OperationContext, ToolCallOperation)> {
    let agent = make_keypair();
    let cap = make_capability(
        kernel,
        &agent,
        make_scope(vec![make_grant("srv-a", "read_file")]),
        300,
    );
    let session = kernel.open_session(agent.public_key().id().to_hex(), vec![cap.clone()])?;
    kernel.activate_session(&session)?;
    Ok((
        make_operation_context(
            &session,
            "session-report-request",
            &agent.public_key().id().to_hex(),
        ),
        ToolCallOperation {
            dpop_proof: None,
            capability: cap,
            server_id: "srv-a".into(),
            tool_name: "read_file".into(),
            arguments: serde_json::json!({"path": "/original"}),
            governed_intent: None,
            approval_token: None,
            approval_tokens: Vec::new(),
            threshold_approval_proposal: None,
            supplemental_authorization: None,
            execution_nonce: None,
            model_metadata: None,
            extra_metadata: None,
        },
    ))
}

#[test]
fn report_binds_original_operation_and_exact_content_without_caller_authority() -> TestResult {
    let (kernel, pin) = observation_kernel()?;
    let (context, mut operation) = report_operation(&kernel)?;
    operation.execution_nonce = Some(serde_json::json!({"invalid": "original nonce"}));
    operation.extra_metadata = Some(serde_json::json!({
        "budget_authority": {"authorized": true}, "financial": {"cost_charged": 100},
        "tenant_id": "forged",
        "session_report": {"execution_outcome": "completed"}, "secret": "do not copy",
    }));
    let snapshot = observation_snapshot(&kernel, &context)?;
    let receipt = kernel.record_session_tool_failure(&context, &operation)?;
    assert_observation(&receipt, &pin, &snapshot, None, "session_report")?;
    assert_eq!(receipt.policy_hash, kernel.config.policy_hash);
    assert!(receipt.action.verify_hash()?);
    assert_eq!(receipt.action.parameters, operation.arguments);
    assert_eq!(receipt.receipt_kind, ReceiptKind::TraceObservation);
    assert_eq!(receipt.boundary_class, BoundaryClass::DetectOnly);
    assert_eq!(
        receipt.observation_outcome,
        Some(ObservationOutcome::Observed)
    );
    assert_eq!(receipt.tool_origin, ToolOrigin::ChioInternal);
    assert_eq!(receipt.trust_level, TrustLevel::Verified);
    assert!(receipt.decision.is_none());
    assert!(!receipt.is_allowed());
    assert!(receipt.financial_budget_authority_metadata().is_none());
    assert!(receipt.evidence.is_empty());
    let metadata = receipt.metadata.as_ref().ok_or("metadata missing")?;
    assert!(metadata.get("budget_authority").is_none());
    assert!(metadata.get("financial").is_none());
    assert!(metadata.get("secret").is_none());
    let event = metadata.get("session_report").ok_or("report missing")?;
    assert_eq!(event["kind"], "evaluation_failure_reported");
    assert_eq!(event["execution_outcome"], "unknown");
    assert_eq!(
        event["operation_sha256"],
        sha256_hex(&canonical_json_bytes(&operation)?)
    );
    assert_eq!(
        event["capability_sha256"],
        sha256_hex(&canonical_json_bytes(&operation.capability)?)
    );
    assert_eq!(
        event["context_sha256"],
        sha256_hex(&canonical_json_bytes(&context)?)
    );
    assert_eq!(
        receipt.content_hash,
        sha256_hex(&canonical_json_bytes(event)?)
    );
    let session = kernel
        .session(&context.session_id)
        .ok_or("session missing")?;
    assert!(session.inflight().is_empty());
    assert!(session.request_lineage(&context.request_id).is_none());
    let log = kernel.receipt_log();
    assert_eq!(
        canonical_json_bytes(&receipt)?,
        canonical_json_bytes(&log.receipts()[0])?
    );
    Ok(())
}

#[test]
fn report_tenant_is_explicit_session_snapshot_not_ambient_or_caller_metadata() -> TestResult {
    let (kernel, pin) = observation_kernel()?;
    let (context, operation) = report_operation(&kernel)?;
    let _request_scope = kernel.scope_receipt_tenant_id_for_request(
        context.request_id.as_str(),
        Some("ambient-request".into()),
    );
    let _thread_scope = scope_receipt_tenant_id(Some("ambient-thread".into()));
    let snapshot = observation_snapshot(&kernel, &context)?;
    let anonymous = kernel.record_session_tool_failure(&context, &operation)?;
    assert_observation(&anonymous, &pin, &snapshot, None, "session_report")?;
    assert!(anonymous.tenant_id.is_none());
    kernel.set_session_auth_context(
        &context.session_id,
        oauth_auth_with_enterprise_tenant("tenant-A"),
    )?;
    let snapshot = observation_snapshot(&kernel, &context)?;
    let receipt = kernel.record_session_tool_failure(&context, &operation)?;
    assert_observation(
        &receipt,
        &pin,
        &snapshot,
        Some("tenant-A"),
        "session_report",
    )?;
    assert_eq!(receipt.tenant_id.as_deref(), Some("tenant-A"));
    kernel.begin_session_request(&context, OperationKind::ToolCall, true)?;
    kernel.set_session_auth_context(
        &context.session_id,
        oauth_auth_with_enterprise_tenant("tenant-B"),
    )?;
    let before = kernel.receipt_log().receipts().len();
    assert!(
        matches!(kernel.record_session_tool_failure(&context, &operation),
        Err(KernelError::ReceiptSigningFailed(reason)) if reason.contains("different authentication epoch"))
    );
    assert_eq!(kernel.receipt_log().receipts().len(), before);
    Ok(())
}

#[test]
fn unknown_or_mismatched_session_cannot_mint_a_report() -> TestResult {
    let kernel = make_kernel(make_config());
    let (context, operation) = report_operation(&kernel)?;
    let mut wrong_agent = context.clone();
    wrong_agent.agent_id = "other-agent".into();
    assert!(matches!(
        kernel.record_session_tool_failure(&wrong_agent, &operation),
        Err(KernelError::Session(
            crate::session::SessionError::ContextAgentMismatch { .. }
        ))
    ));
    let mut unknown = context;
    unknown.session_id = SessionId::new("unknown-session");
    assert!(matches!(
        kernel.record_session_tool_failure(&unknown, &operation),
        Err(KernelError::UnknownSession(_))
    ));
    assert!(kernel.receipt_log().receipts().is_empty());
    Ok(())
}

#[test]
fn repeated_failure_reports_have_distinct_signed_ids() -> TestResult {
    let (kernel, pin) = observation_kernel()?;
    let (context, operation) = report_operation(&kernel)?;
    let snapshot = observation_snapshot(&kernel, &context)?;
    let first = kernel.record_session_tool_failure(&context, &operation)?;
    assert_observation(&first, &pin, &snapshot, None, "session_report")?;
    let second = kernel.record_session_tool_failure(&context, &operation)?;
    assert_observation(&second, &pin, &snapshot, None, "session_report")?;
    assert_ne!(first.id, second.id);
    assert_eq!(first.content_hash, second.content_hash);
    assert_eq!(kernel.receipt_log().receipts().len(), 2);
    Ok(())
}

#[test]
fn missing_required_receipt_store_cannot_return_a_report() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let (context, operation) = report_operation(&kernel)?;
    kernel.config.allow_ephemeral_receipt_log = false;
    assert!(
        matches!(kernel.record_session_tool_failure(&context, &operation),
        Err(KernelError::Internal(reason)) if reason.contains("no receipt store"))
    );
    assert!(kernel.receipt_log().receipts().is_empty());
    Ok(())
}

#[test]
fn dead_writer_cannot_return_a_report() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let (context, operation) = report_operation(&kernel)?;
    kernel.set_receipt_store(Box::new(DeadWriterReceiptStore))?;
    assert!(
        matches!(kernel.record_session_tool_failure(&context, &operation),
        Err(KernelError::Internal(reason)) if reason.contains("commit writer is not serving"))
    );
    assert!(kernel.receipt_log().receipts().is_empty());
    Ok(())
}

#[test]
fn append_failure_cannot_return_or_locally_mirror_a_report() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let (context, operation) = report_operation(&kernel)?;
    let called = Arc::new(AtomicBool::new(false));
    kernel.set_receipt_store(Box::new(FailingAppendReceiptStore {
        called: called.clone(),
    }))?;
    assert!(kernel
        .record_session_tool_failure(&context, &operation)
        .is_err());
    assert!(called.load(Ordering::SeqCst));
    assert!(kernel.receipt_log().receipts().is_empty());
    Ok(())
}

#[derive(Clone, Copy)]
enum ReportFailure {
    Signing,
    Selector,
}

// Install a live Receipt slot before opening the session. Arm the fault
// at the same point where the caller would submit the failure report.
struct ReportBackend {
    key: Keypair,
    failure: ReportFailure,
    armed: AtomicBool,
    attempts: AtomicUsize,
    refused_selectors: AtomicUsize,
}

impl ReportBackend {
    fn new(failure: ReportFailure) -> Arc<Self> {
        Arc::new(Self {
            key: make_keypair(),
            failure,
            armed: AtomicBool::new(false),
            attempts: AtomicUsize::new(0),
            refused_selectors: AtomicUsize::new(0),
        })
    }
}

impl chio_core_types::crypto::Signer for ReportBackend {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        if self.armed.load(Ordering::SeqCst) && matches!(self.failure, ReportFailure::Selector) {
            self.refused_selectors.fetch_add(1, Ordering::SeqCst);
            return Err(chio_core_types::Error::InvalidPublicKey(
                "selector unavailable".into(),
            ));
        }
        Ok(self.key.public_key())
    }

    fn sign(
        &self,
        message: chio_core_types::crypto::SigningMessage<'_>,
    ) -> chio_core_types::Result<chio_core_types::crypto::SigningOutcome> {
        if self.armed.load(Ordering::SeqCst) {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if matches!(self.failure, ReportFailure::Signing) {
                return Err(chio_core_types::Error::InvalidSignature(
                    "test signer unavailable".into(),
                ));
            }
        }
        chio_core_types::crypto::Signer::sign(&self.key, message)
    }
}

fn report_slots(
    receipt: RoleSigner,
    capability: RoleSigner,
) -> Result<KernelAuthorities, KernelAuthoritiesError> {
    KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt,
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(make_keypair())),
            capability,
            checkpoint: Some(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(make_keypair()),
            )),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
}

fn report_kernel(backend: &Arc<ReportBackend>) -> TestResult<(ChioKernel, PublicKey)> {
    let issuer = make_keypair();
    let pin = issuer.public_key();
    let mut config = make_config();
    config.authorities = Arc::new(report_slots(
        RoleSigner::new(AuthorityRole::Receipt, backend.clone()),
        RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
    )?);
    Ok((make_kernel(config), pin))
}

#[test]
fn failed_signer_cannot_fall_back_to_an_independent_key() -> TestResult {
    let backend = ReportBackend::new(ReportFailure::Signing);
    let (kernel, _) = report_kernel(&backend)?;
    let (context, operation) = report_operation(&kernel)?;
    backend.armed.store(true, Ordering::SeqCst);
    assert!(matches!(
        kernel.record_session_tool_failure(&context, &operation),
        Err(KernelError::ReceiptSigningFailed(reason)) if reason.contains("test signer unavailable")
    ));
    assert_eq!(backend.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(backend.refused_selectors.load(Ordering::SeqCst), 0);
    assert!(kernel.receipt_log().receipts().is_empty());
    Ok(())
}

#[test]
fn receipt_signing_public_key_fails_closed_on_unreadable_identity() -> TestResult {
    let backend = ReportBackend::new(ReportFailure::Selector);
    let receipt_pin = backend.key.public_key();
    let (kernel, capability_pin) = report_kernel(&backend)?;
    let (context, operation) = report_operation(&kernel)?;
    let selection = kernel.authority_snapshot();
    backend.armed.store(true, Ordering::SeqCst);

    // Historical verification retains the selected ID. Signing still has
    // to obtain a matching backend identity for this particular signature.
    assert_eq!(
        selection.authorities().key_id(AuthorityRole::Receipt),
        Some(receipt_pin.id())
    );
    assert!(matches!(
        kernel.record_session_tool_failure(&context, &operation),
        Err(KernelError::ReceiptSigningFailed(reason))
            if reason.contains("invalid signature: signer returned an artifact from a different identity")
    ));
    assert_eq!(backend.refused_selectors.load(Ordering::SeqCst), 1);
    assert_eq!(backend.attempts.load(Ordering::SeqCst), 1);
    assert!(kernel.receipt_log().receipts().is_empty());

    // Proposals have a separately installed Capability authority.
    assert!(selection
        .current_capability_issuer(&receipt_pin.id())
        .is_none());
    assert_eq!(
        selection.current_capability_issuer(&capability_pin.id()),
        Some(capability_pin.clone())
    );
    assert_eq!(
        kernel.threshold_proposal_signing_key(&selection)?,
        capability_pin
    );
    kernel.ensure_threshold_proposal_signer_ready(&selection)?;
    Ok(())
}

#[test]
fn unreadable_receipt_or_proposal_selector_prevents_installation() {
    for role in [AuthorityRole::Receipt, AuthorityRole::Capability] {
        let backend = ReportBackend::new(ReportFailure::Selector);
        backend.armed.store(true, Ordering::SeqCst);
        let slot = |assigned| {
            if assigned == role {
                RoleSigner::new(assigned, backend.clone())
            } else {
                RoleSigner::new(assigned, Arc::new(make_keypair()))
            }
        };
        assert!(matches!(
            report_slots(slot(AuthorityRole::Receipt), slot(AuthorityRole::Capability)),
            Err(KernelAuthoritiesError::SignerUnavailable { role: rejected }) if rejected == role
        ));
        assert_eq!(backend.attempts.load(Ordering::SeqCst), 0);
        assert_eq!(backend.refused_selectors.load(Ordering::SeqCst), 1);
    }
}
