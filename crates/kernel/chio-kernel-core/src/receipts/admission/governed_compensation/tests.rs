use super::*;
use crate::test_keys::PinnedRoleKeys;
use crate::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};
use alloc::{boxed::Box, format, sync::Arc, vec};
use chio_core_types::capability::{
    attenuation::scope_hash,
    features::CapabilityNegotiation,
    governance::ACTIVE_RESPONSE_SERVER_ID,
    scope::{ChioScope, Operation, ToolGrant},
    token::CapabilityTokenBody,
};
use chio_core_types::crypto::{
    AuthorityRole, KeyId, Keypair, Signer, SigningMessage, SigningOutcome,
};
use chio_core_types::receipt::decision::ToolCallAction;
use chio_core_types::receipt::signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY;
use core::sync::atomic::{AtomicUsize, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;
const EFFECT: GovernedResponseEffect = GovernedResponseEffect::ThrottleSession;
const REASON: &str = "approval cancelled";

struct CountedKey {
    key: Keypair,
    reads: AtomicUsize,
    signatures: AtomicUsize,
}

impl Signer for CountedKey {
    fn public_key(&self) -> Result<PublicKey, chio_core_types::Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core_types::Error> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        self.key.sign(message)
    }
}

struct Attempt<'a>(GovernedCompensationBinding<'a>);

struct Fixture {
    verified: VerifiedCapability,
    partial: VerifiedCapability,
    token: CapabilityToken,
    backend: Arc<CountedKey>,
    executor_key: PublicKey,
    receipt_key: PublicKey,
    coordinator: String,
    authorization: String,
    operation_id: String,
    approval_action_id: String,
    request_hash: String,
    policy_hash: String,
}

// Construct the existing admission identity independently of the signer.
fn operation_id(
    kind: &str,
    coordinator: &str,
    authorization: &str,
    request_hash: &str,
) -> TestResult<String> {
    let mut bytes = b"chio.security-admission-operation.v1\0".to_vec();
    bytes.extend(canonical_json_bytes(&json!({
        "kind": kind,
        "coordinatorAuthorityId": coordinator,
        "requestId": "request",
        "capabilityId": "operator",
        "authorizationCapabilityHash": authorization,
        "requestBindingHash": request_hash,
    }))?);
    Ok(sha256_hex(&bytes))
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[21; 32]);
        let executor_key = Keypair::from_seed(&[22; 32]).public_key();
        let key = Keypair::from_seed(&[23; 32]);
        let receipt_key = key.public_key();
        let issuer_id = issuer.public_key().id();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: ACTIVE_RESPONSE_SERVER_ID.into(),
                tool_name: EFFECT.tool_name().into(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let body = CapabilityTokenBody {
            id: "operator".into(),
            issuer: issuer_id,
            subject: executor_key.id(),
            scope,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer));
        let token = CapabilityToken::sign(body, &signer)?;
        let clock = FixedClock::new(150);
        let verified = verify_capability_full(
            &token,
            &keys,
            &clock,
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| (*id == issuer_id).then(|| root.clone()),
            &mut NoopBudgetRegistry,
        )
        .map_err(|err| format!("full verification failed: {err:?}"))?;
        let partial = verify_capability(&token, &keys, &clock)
            .map_err(|err| format!("local verification failed: {err:?}"))?;
        let mut identity = b"chio.active-response-executor-authority.v1\0".to_vec();
        identity.extend(canonical_json_bytes(&json!({
            "executorSubject": executor_key.id(), "generation": 1,
            "schema": "chio.active-response-executor-authority.v1",
        }))?);
        let coordinator = sha256_hex(&identity);
        let authorization = sha256_hex(&canonical_json_bytes(&token)?);
        let request_hash = sha256_hex(b"request");
        let operation_id = operation_id(
            "governed_active_response",
            &coordinator,
            &authorization,
            &request_hash,
        )?;
        Ok(Self {
            verified,
            partial,
            token,
            backend: Arc::new(CountedKey {
                key,
                reads: AtomicUsize::new(0),
                signatures: AtomicUsize::new(0),
            }),
            executor_key,
            receipt_key,
            coordinator,
            authorization,
            operation_id,
            approval_action_id: sha256_hex(b"authenticated pending approval action"),
            request_hash,
            policy_hash: sha256_hex(b"policy"),
        })
    }

    fn binding(&self) -> TestResult<GovernedCompensationBinding<'_>> {
        let signer = self.receipt_key.id();
        Ok(GovernedCompensationBinding {
            verified: &self.verified,
            operator_token: &self.token,
            operation: ReceiptOperation {
                request_id: "request",
                tenant_id: Some("tenant"),
                operation_id: Some(&self.operation_id),
                signer,
            },
            ordered_effects: &[EFFECT],
            coordinator_authority_id: &self.coordinator,
            request_binding_hash: &self.request_hash,
            authorization_capability_hash: &self.authorization,
            approval_action_id: &self.approval_action_id,
            policy_hash: &self.policy_hash,
            terminal_version: 3,
            executor_key: &self.executor_key,
            receipt_key: &self.receipt_key,
            reason: REASON,
            visible: ReceiptSigningHandle::from_content_preimage(b"null".to_vec()),
            body: ChioReceiptBody {
                id: "rcpt-cancel".into(),
                timestamp: 151,
                capability_id: self.verified.id().into(),
                tool_server: "chio.kernel".into(),
                tool_name: "admission_compensation".into(),
                action: ToolCallAction::from_parameters(json!({
                    "operation_id": self.operation_id,
                    "request_binding_hash": self.request_hash,
                    "terminal_state": "compensated_before_dispatch",
                }))?,
                decision: Some(Decision::Deny {
                    reason: REASON.into(),
                    guard: "kernel.admission_compensation".into(),
                }),
                receipt_kind: ReceiptKind::MediatedDecision,
                boundary_class: BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: ToolOrigin::CallerExecuted,
                redaction_mode: RedactionMode::None,
                actor_chain: vec![],
                content_hash: sha256_hex(b"null"),
                policy_hash: self.policy_hash.clone(),
                evidence: vec![],
                trust_level: TrustLevel::Mediated,
                tenant_id: Some("tenant".into()),
                signer,
                subject: Some(self.verified.subject()),
                metadata: Some(json!({
                    "receipt_context": {"request_id": "request"},
                    "protocol_admission": {"admission_operation": {
                        "operation_id": self.operation_id, "state": "compensated_before_dispatch",
                        "approval_action_id": self.approval_action_id,
                        "dispatch_state": "not_started", "version": 3, "last_error": REASON,
                    }},
                    "chio_runtime": {"identity_disposition": "terminal"},
                })),
            },
        })
    }

    fn sign(
        &self,
        binding: GovernedCompensationBinding<'_>,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let role = RoleSigner::new(AuthorityRole::Receipt, self.backend.clone());
        GovernedCompensationSigner::new(&role, |Attempt(binding)| Ok(binding))?
            .sign(Attempt(binding))
    }

    fn untouched(&self) {
        assert_eq!(self.backend.reads.load(Ordering::SeqCst), 0);
        assert_eq!(self.backend.signatures.load(Ordering::SeqCst), 0);
    }

    fn refuse(&self, binding: GovernedCompensationBinding<'_>) {
        assert!(self.sign(binding).is_err());
        self.untouched();
    }
}

#[test]
fn classified_cancellation_signs_only_the_original_subject_and_denial() -> TestResult {
    let fixture = Fixture::new()?;
    let signed = fixture
        .sign(fixture.binding()?)
        .map_err(|e| format!("valid compensation refused: {e:?}"))?;
    assert!(signed.verify_signature_for_subject(&fixture.receipt_key, &fixture.verified.subject())?);
    assert_eq!(signed.content_hash, sha256_hex(b"null"));
    assert!(
        matches!(signed.decision, Some(Decision::Deny {reason, guard})
        if reason == REASON && guard == "kernel.admission_compensation")
    );
    assert_eq!(
        signed.metadata.ok_or("missing metadata")?[CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY],
        "rcpt-cancel"
    );
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn failed_host_projection_and_wrong_role_cannot_query_the_key() -> TestResult {
    let fixture = Fixture::new()?;
    let wrong_role = RoleSigner::new(AuthorityRole::Capability, fixture.backend.clone());
    assert!(GovernedCompensationSigner::new(&wrong_role, |Attempt(binding)| Ok(binding)).is_err());
    let role = RoleSigner::new(AuthorityRole::Receipt, fixture.backend.clone());
    let signer = GovernedCompensationSigner::new(&role, |_: Attempt<'_>| Err(AdmissionMismatch))
        .map_err(|e| format!("Receipt role refused: {e:?}"))?;
    assert!(matches!(
        signer.sign(Attempt(fixture.binding()?)),
        Err(AdmissionMismatch)
    ));
    fixture.untouched();
    Ok(())
}

#[test]
fn operator_installation_and_request_substitutions_are_refused_before_key_access() -> TestResult {
    let fixture = Fixture::new()?;
    let mutations: &[fn(&mut GovernedCompensationBinding<'_>)] = &[
        |b| b.ordered_effects = &[],
        |b| b.operation.request_id = "different",
        |b| b.operation.tenant_id = None,
        |b| b.operation.operation_id = None,
        |b| b.operation.signer = b.executor_key.id(),
        |b| b.receipt_key = b.executor_key,
        |b| b.executor_key = b.receipt_key,
        |b| b.coordinator_authority_id = b.policy_hash,
        |b| b.authorization_capability_hash = b.policy_hash,
        |b| b.request_binding_hash = b.policy_hash,
        |b| b.body.policy_hash = sha256_hex(b"another policy"),
        |b| b.body.tenant_id = Some("different".into()),
        |b| b.body.subject = None,
        |b| b.body.capability_id = "another operator".into(),
    ];
    for mutate in mutations {
        let mut binding = fixture.binding()?;
        mutate(&mut binding);
        fixture.refuse(binding);
    }
    let mut partial = fixture.binding()?;
    partial.verified = &fixture.partial;
    fixture.refuse(partial);
    let mut changed = fixture.token.body();
    changed.expires_at -= 1;
    let replacement = CapabilityToken::sign(
        changed,
        &RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[21; 32])),
        ),
    )?;
    let mut other = fixture.binding()?;
    other.operator_token = &replacement;
    fixture.refuse(other);
    Ok(())
}

#[test]
fn tool_dispatch_cannot_be_substituted_even_with_matching_action_and_metadata() -> TestResult {
    let fixture = Fixture::new()?;
    let id = operation_id(
        "tool_dispatch",
        &fixture.coordinator,
        &fixture.authorization,
        &fixture.request_hash,
    )?;
    let mut binding = fixture.binding()?;
    binding.operation.operation_id = Some(&id);
    let mut parameters = binding.body.action.parameters.clone();
    parameters["operation_id"] = json!(id);
    binding.body.action = ToolCallAction::from_parameters(parameters)?;
    binding.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
        ["admission_operation"]["operation_id"] = json!(id);
    fixture.refuse(binding);
    Ok(())
}

#[test]
fn replacement_receipt_backend_cannot_sign_for_the_original_key() -> TestResult {
    let mut fixture = Fixture::new()?;
    fixture.receipt_key = Keypair::from_seed(&[24; 32]).public_key();
    assert!(matches!(
        fixture.sign(fixture.binding()?),
        Err(ReceiptSigningError::SignerKeyMismatch)
    ));
    assert!(fixture.backend.reads.load(Ordering::SeqCst) > 0);
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn wrong_decision_envelope_or_output_cannot_reach_the_backend() -> TestResult {
    let fixture = Fixture::new()?;
    let mutations: &[fn(&mut GovernedCompensationBinding<'_>)] = &[
        |b| b.body.decision = Some(Decision::Allow),
        |b| b.body.decision = None,
        |b| {
            b.body.decision = Some(Decision::Cancelled {
                reason: REASON.into(),
            })
        },
        |b| {
            b.body.decision = Some(Decision::Deny {
                reason: REASON.into(),
                guard: "other".into(),
            })
        },
        |b| {
            b.body.decision = Some(Decision::Deny {
                reason: "changed".into(),
                guard: "kernel.admission_compensation".into(),
            })
        },
        |b| b.reason = "other cancellation",
        |b| b.body.tool_server = "other".into(),
        |b| b.body.tool_name = "governed_active_response".into(),
        |b| b.body.receipt_kind = ReceiptKind::TraceObservation,
        |b| b.body.tool_origin = ToolOrigin::ChioInternal,
        |b| b.body.boundary_class = BoundaryClass::DetectOnly,
        |b| b.body.trust_level = TrustLevel::Verified,
        |b| b.body.action.parameter_hash = sha256_hex(b"changed"),
        |b| b.body.content_hash = sha256_hex(b"changed"),
        |b| {
            b.visible = ReceiptSigningHandle::from_content_preimage(b"{}".to_vec());
            b.body.content_hash = sha256_hex(b"{}");
        },
    ];
    for mutate in mutations {
        let mut binding = fixture.binding()?;
        mutate(&mut binding);
        fixture.refuse(binding);
    }
    Ok(())
}

#[test]
fn only_fresh_not_started_terminal_metadata_can_be_signed() -> TestResult {
    let fixture = Fixture::new()?;
    for (field, value) in [
        ("state", json!("completed")),
        ("dispatch_state", json!("effect_completed")),
        ("state", json!("dispatch_committed")),
        ("dispatch_state", json!("committed")),
        ("version", json!(2)),
        ("last_error", json!(null)),
        ("last_error", json!("changed")),
    ] {
        let mut binding = fixture.binding()?;
        binding.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
            ["admission_operation"][field] = value;
        fixture.refuse(binding);
    }
    for (field, value) in [
        ("request_binding_hash", json!(sha256_hex(b"other"))),
        ("terminal_state", json!("completed")),
        ("executor_receipt_id", json!("effect")),
    ] {
        let mut binding = fixture.binding()?;
        let mut parameters = binding.body.action.parameters.clone();
        parameters[field] = value;
        binding.body.action = ToolCallAction::from_parameters(parameters)?;
        fixture.refuse(binding);
    }
    let mut retained = fixture.binding()?;
    retained.body.metadata.as_mut().ok_or("missing metadata")?["chio_runtime"]
        ["identity_disposition"] = json!("retained");
    fixture.refuse(retained);
    for version in [0, 1, 2, 4, u64::MAX] {
        let mut binding = fixture.binding()?;
        binding.terminal_version = version;
        binding.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
            ["admission_operation"]["version"] = json!(version);
        fixture.refuse(binding);
    }
    for field in [
        "active_response_terminal_evidence",
        "session_anchor",
        CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY,
    ] {
        let mut binding = fixture.binding()?;
        binding.body.metadata.as_mut().ok_or("missing metadata")?[field] = json!("ambient");
        fixture.refuse(binding);
    }
    Ok(())
}

#[test]
fn pending_approval_action_is_required_before_signing_and_covered_by_the_signature() -> TestResult {
    let fixture = Fixture::new()?;
    let other = sha256_hex(b"other pending approval action");
    let mut changed = fixture.binding()?;
    changed.approval_action_id = &other;
    fixture.refuse(changed);
    let mut replaced = fixture.binding()?;
    replaced.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
        ["admission_operation"]["approval_action_id"] = json!(other);
    fixture.refuse(replaced);
    let mut missing = fixture.binding()?;
    missing.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
        ["admission_operation"]
        .as_object_mut()
        .ok_or("missing operation")?
        .remove("approval_action_id")
        .ok_or("missing approval")?;
    fixture.refuse(missing);
    let uppercase = "A".repeat(64);
    for invalid in ["", "approval", uppercase.as_str()] {
        let mut malformed = fixture.binding()?;
        malformed.approval_action_id = invalid;
        malformed.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
            ["admission_operation"]["approval_action_id"] = json!(invalid);
        fixture.refuse(malformed);
    }
    let mut signed = fixture
        .sign(fixture.binding()?)
        .map_err(|e| format!("valid compensation refused: {e:?}"))?;
    assert!(signed.verify_signature(&fixture.receipt_key)?);
    let operation = &mut signed.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
        ["admission_operation"];
    assert_eq!(operation["approval_action_id"], fixture.approval_action_id);
    operation["approval_action_id"] = json!(other);
    // Rebuild the public ID too, forcing the signature check to reject the edit.
    let replacement_id = chio_core_types::receipt::body::chio_receipt_id(&signed.body())?;
    assert_ne!(signed.id, replacement_id);
    signed.id = replacement_id;
    assert!(!signed.verify_signature(&fixture.receipt_key)?);
    assert_eq!(fixture.backend.signatures.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn invalid_bounded_reason_fails_even_if_all_projections_agree() -> TestResult {
    let fixture = Fixture::new()?;
    let oversized = "é".repeat(513);
    for reason in ["", "cancel\0led", oversized.as_str()] {
        let mut binding = fixture.binding()?;
        binding.reason = reason;
        binding.body.decision = Some(Decision::Deny {
            reason: reason.into(),
            guard: "kernel.admission_compensation".into(),
        });
        binding.body.metadata.as_mut().ok_or("missing metadata")?["protocol_admission"]
            ["admission_operation"]["last_error"] = json!(reason);
        fixture.refuse(binding);
    }
    Ok(())
}
