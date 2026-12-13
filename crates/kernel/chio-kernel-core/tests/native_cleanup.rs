//! A pre-dispatch cleanup failure can attest to the failed release only.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use chio_core_types::{
    capability::{
        attenuation::scope_hash,
        caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA},
        features::CapabilityNegotiation,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{
        canonical_json_bytes, sha256_hex, AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner,
        Signer, SigningMessage, SigningOutcome,
    },
    receipt::{
        body::{prepare_receipt_body_for_signing, ChioReceipt, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
        kinds::{
            BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
        },
        metadata::{
            BUDGET_AUTHORITY_METADATA_KEY, CHANNEL_METADATA_KEY, FINANCIAL_METADATA_KEY,
            GOVERNED_TRANSACTION_METADATA_KEY,
        },
        signing::ReceiptSigningHandle,
    },
};
use chio_kernel_core::{
    sign_receipt_with_handle, verify_capability, verify_capability_full, FixedClock,
    NativeCleanupBinding, NativeCleanupSigner, NoopBudgetRegistry, ReceiptSigner,
    ReceiptSigningError::{self, AdmissionMismatch, SignerKeyMismatch},
    VerifiedCapability,
};
use serde_json::{json, Value};

#[path = "support/charged.rs"]
mod charged;
#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const REQUEST: &str = "cleanup-request";
const SERVER: &str = "records";
const TOOL: &str = "update";
const CAPABILITY: &str = "cleanup-capability";
const TENANT: &str = "tenant-a";

struct CountedKey {
    key: Keypair,
    calls: AtomicUsize,
}

impl Signer for CountedKey {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.key, message)
    }
}

// Freeze the host's fault report before preparing a proposed receipt.
struct Report {
    metadata: Value,
    content: Vec<u8>,
    hash: String,
}

impl Report {
    fn new(metadata: Value) -> TestResult<Self> {
        let content = canonical_json_bytes(&metadata)?;
        let hash = sha256_hex(&content);
        Ok(Self {
            metadata,
            content,
            hash,
        })
    }

    fn handle(&self) -> ReceiptSigningHandle {
        ReceiptSigningHandle::from_content_preimage(self.content.clone())
    }
}

struct Fixture {
    token: CapabilityToken,
    keys: PinnedRoleKeys,
    verified: VerifiedCapability,
    issuer: KeyId,
    subject: KeyId,
    receipt_pin: PublicKey,
    signer: RoleSigner,
    backend: Arc<CountedKey>,
    namespace: String,
    policy: String,
    arguments: Value,
}

// Each attempt consumes a distinct host fault, never an ordinary allow permit.
struct FailedRelease<'a>(NativeCleanupBinding<'a>);

fn project(fault: FailedRelease<'_>) -> NativeCleanupBinding<'_> {
    fault.0
}

impl Fixture {
    fn new(session: Option<&CapabilitySecurityBinding>) -> TestResult<Self> {
        let issuer_key = Keypair::from_seed(&[81; 32]);
        let issuer = issuer_key.public_key().id();
        let subject = subject_key();
        let backend = Arc::new(CountedKey {
            key: Keypair::from_seed(&[83; 32]),
            calls: AtomicUsize::new(0),
        });
        let receipt_pin = backend.key.public_key();
        let signer = RoleSigner::new(AuthorityRole::Receipt, backend.clone());
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer_key.public_key()]);
        let grant = |name: &str| ToolGrant {
            server_id: SERVER.into(),
            tool_name: name.into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let scope = ChioScope {
            grants: vec![grant("read"), grant(TOOL)],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let body = CapabilityTokenBody {
            id: CAPABILITY.into(),
            issuer,
            subject,
            scope,
            issued_at: 90,
            expires_at: 110,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let authority = capability_signer(&issuer_key);
        let token = match session {
            Some(binding) => {
                CapabilityToken::sign_with_security_binding(body, binding.clone(), &authority)?
            }
            None => CapabilityToken::sign(body, &authority)?,
        };
        let verified = verify_capability_full(
            &token,
            &keys,
            &FixedClock::new(100),
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| (*id == issuer).then(|| root.clone()),
            &mut NoopBudgetRegistry,
        )
        .map_err(|err| format!("{err:?}"))?;
        assert_eq!(verified.subject(), subject);
        assert_eq!(verified.issuer(), issuer);
        Ok(Self {
            token,
            keys,
            verified,
            issuer,
            subject,
            receipt_pin,
            signer,
            backend,
            namespace: sha256_hex(b"request namespace"),
            policy: sha256_hex(b"original policy"),
            arguments: json!({"record":"example"}),
        })
    }

    fn metadata(&self) -> Value {
        json!({
            "receipt_context":{"request_id": REQUEST, "request_namespace_digest": self.namespace},
            "attribution":{
                "subject_key": self.subject.to_hex(), "issuer_key": self.issuer.to_hex(),
                "grant_index": 1, "delegation_depth": 0
            },
            "chio_runtime":{
                "pre_dispatch_cleanup_failed": true,
                "pre_dispatch_cleanup_reason": "tool evaluation future dropped before dispatch with cleanup fault",
                "pre_dispatch_cleanup_faults": [{
                    "step":"runtime_admission_release", "reason":"release failed", "hold_ids":["lease-a"]
                }]
            }
        })
    }

    fn fault<'a>(&'a self, report: &'a Report) -> FailedRelease<'a> {
        FailedRelease(NativeCleanupBinding {
            verified: &self.verified,
            signer: self.receipt_pin.id(),
            request_id: REQUEST,
            namespace: &self.namespace,
            tenant_id: Some(TENANT),
            server_id: SERVER,
            tool_name: TOOL,
            arguments: &self.arguments,
            policy_hash: &self.policy,
            metadata_hash: &report.hash,
            grant_index: 1,
            security_binding: None,
        })
    }

    fn body(&self, report: &Report) -> TestResult<ChioReceiptBody> {
        Ok(ChioReceiptBody {
            id: "cleanup-nonce".into(),
            timestamp: 100,
            capability_id: CAPABILITY.into(),
            tool_server: SERVER.into(),
            tool_name: TOOL.into(),
            action: ToolCallAction::from_parameters(self.arguments.clone())?,
            decision: None,
            receipt_kind: ReceiptKind::TraceObservation,
            boundary_class: BoundaryClass::DetectOnly,
            observation_outcome: Some(ObservationOutcome::Observed),
            tool_origin: ToolOrigin::ChioInternal,
            redaction_mode: RedactionMode::None,
            actor_chain: vec![],
            content_hash: report.hash.clone(),
            policy_hash: self.policy.clone(),
            evidence: vec![],
            metadata: Some(report.metadata.clone()),
            trust_level: TrustLevel::Verified,
            tenant_id: Some(TENANT.into()),
            signer: self.receipt_pin.id(),
            subject: Some(self.subject),
        })
    }

    fn sign(
        &self,
        fault: FailedRelease<'_>,
        body: ChioReceiptBody,
        content: &Report,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        NativeCleanupSigner::new(&self.signer, project)?.sign_with_handle(
            fault,
            body,
            content.handle(),
        )
    }

    #[track_caller]
    fn refuse(
        &self,
        fault: FailedRelease<'_>,
        body: ChioReceiptBody,
        content: &Report,
        expected: ReceiptSigningError,
    ) {
        let before = self.backend.calls.load(Ordering::SeqCst);
        assert_eq!(self.sign(fault, body, content).err(), Some(expected));
        assert_eq!(self.backend.calls.load(Ordering::SeqCst), before);
    }
}

fn subject_key() -> KeyId {
    Keypair::from_seed(&[82; 32]).public_key().id()
}

#[test]
fn native_cleanup_signs_a_nonterminal_observation_for_the_original_subject() -> TestResult {
    let f = Fixture::new(None)?;
    let report = Report::new(f.metadata())?;
    let body = f.body(&report)?;
    let expected = prepare_receipt_body_for_signing(body.clone())?;
    let receipt = f
        .sign(f.fault(&report), body, &report)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(receipt.signer, f.receipt_pin.id());
    assert_eq!(receipt.subject, Some(f.subject));
    assert!(receipt.verify_signature_for_subject(&f.receipt_pin, &f.subject)?);
    assert_eq!(receipt.id, expected.id);
    assert_eq!(receipt.metadata, expected.metadata);
    assert_eq!(receipt.content_hash, sha256_hex(&report.content));
    assert_eq!(receipt.receipt_kind, ReceiptKind::TraceObservation);
    assert_eq!(
        receipt.observation_outcome,
        Some(ObservationOutcome::Observed)
    );
    assert!(receipt.decision.is_none());
    assert!(!receipt
        .semantic_fields()
        .is_authorized(receipt.decision.as_ref()));
    Ok(())
}

#[test]
fn native_cleanup_cannot_issue_a_decision_or_use_the_subjectless_path() -> TestResult {
    let f = Fixture::new(None)?;
    let report = Report::new(f.metadata())?;
    let ordinary = ReceiptSigner::new(&f.signer).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        sign_receipt_with_handle(f.body(&report)?, &ordinary, report.handle()).err(),
        Some(AdmissionMismatch)
    );
    for decision in [
        Decision::Allow,
        Decision::Cancelled {
            reason: "cancelled".into(),
        },
    ] {
        let mut body = f.body(&report)?;
        body.receipt_kind = ReceiptKind::MediatedDecision;
        body.boundary_class = BoundaryClass::Prevent;
        body.observation_outcome = None;
        body.decision = Some(decision);
        body.trust_level = TrustLevel::Mediated;
        body.validate_signable_semantics()?;
        f.refuse(f.fault(&report), body, &report, AdmissionMismatch);
    }
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn native_cleanup_limits_governed_metadata_to_the_original_intent_provenance() -> TestResult {
    let f = Fixture::new(None)?;
    let provenance = json!({
        "intent_id":"intent-cleanup",
        "intent_hash":sha256_hex(b"intent-cleanup"),
        "purpose":"record cleanup",
        "server_id":SERVER,
        "tool_name":TOOL
    });
    let mut metadata = f.metadata();
    metadata[GOVERNED_TRANSACTION_METADATA_KEY] = provenance.clone();
    let report = Report::new(metadata.clone())?;
    let receipt = f
        .sign(f.fault(&report), f.body(&report)?, &report)
        .map_err(|error| format!("{error:?}"))?;
    assert!(receipt.verify_signature_for_subject(&f.receipt_pin, &f.subject)?);
    assert!(receipt.decision.is_none());
    let intent = receipt
        .governed_transaction_metadata()
        .ok_or("missing governed provenance")?;
    assert_eq!(intent.intent_id, "intent-cleanup");
    assert!(intent.economic_authorization.is_none());

    for (field, value) in [
        ("economic_authorization", json!({"status":"settled"})),
        ("economic_authorization", Value::Null),
        ("max_amount", json!({"currency":"USD","units":1})),
        ("approval", json!({"token_id":"unexpected"})),
        (
            "commerce",
            json!({"seller":"other","shared_payment_token_id":"p"}),
        ),
        ("metered_billing", json!({"settlement_mode":"prepaid"})),
        ("autonomy", json!({"delegation_bond_id":"b"})),
        ("server_id", json!("another-server")),
        ("tool_name", json!("another-tool")),
        ("intent_id", json!("")),
        ("intent_hash", json!("")),
        ("unrecognized", json!(true)),
    ] {
        let mut changed = metadata.clone();
        changed[GOVERNED_TRANSACTION_METADATA_KEY][field] = value;
        let report = Report::new(changed)?;
        f.refuse(
            f.fault(&report),
            f.body(&report)?,
            &report,
            AdmissionMismatch,
        );
    }
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn native_cleanup_refuses_terminal_and_charged_metadata_even_with_matching_content() -> TestResult {
    let f = Fixture::new(None)?;
    let operation = json!({"request_id":REQUEST, "operation_id":sha256_hex(b"operation")});
    for (field, value) in [
        ("admission_operation", operation.clone()),
        (
            "protocol_admission",
            json!({"admission_operation":operation}),
        ),
        (FINANCIAL_METADATA_KEY, charged::block(f.issuer, 1, 0)),
        (
            BUDGET_AUTHORITY_METADATA_KEY,
            json!({"hold_id":"h","authorize":{},"terminal":{}}),
        ),
        (BUDGET_AUTHORITY_METADATA_KEY, Value::Null),
        (CHANNEL_METADATA_KEY, json!({"channel_id":"channel"})),
        (CHANNEL_METADATA_KEY, Value::Null),
        (
            GOVERNED_TRANSACTION_METADATA_KEY,
            json!({"economic_authorization":{}}),
        ),
        (GOVERNED_TRANSACTION_METADATA_KEY, Value::Null),
    ] {
        let mut metadata = f.metadata();
        metadata
            .as_object_mut()
            .ok_or("metadata object")?
            .insert(field.into(), value);
        let report = Report::new(metadata)?;
        f.refuse(
            f.fault(&report),
            f.body(&report)?,
            &report,
            AdmissionMismatch,
        );
    }
    for (field, value) in [
        ("identity_disposition", json!("reusable")),
        ("pre_dispatch_cleanup_failed", json!(false)),
        ("pre_dispatch_cleanup_faults", json!([])),
    ] {
        let mut metadata = f.metadata();
        metadata
            .get_mut("chio_runtime")
            .and_then(Value::as_object_mut)
            .ok_or("runtime object")?
            .insert(field.into(), value);
        let report = Report::new(metadata)?;
        f.refuse(
            f.fault(&report),
            f.body(&report)?,
            &report,
            AdmissionMismatch,
        );
    }
    Ok(())
}

#[test]
fn native_cleanup_requires_full_verification_and_the_covering_grant() -> TestResult {
    let f = Fixture::new(None)?;
    let report = Report::new(f.metadata())?;
    let partial = verify_capability(&f.token, &f.keys, &FixedClock::new(100))
        .map_err(|err| format!("{err:?}"))?;
    let mut fault = f.fault(&report);
    fault.0.verified = &partial;
    f.refuse(fault, f.body(&report)?, &report, AdmissionMismatch);

    // The host and attribution agree on grant 0, but it only covers "read".
    let mut metadata = f.metadata();
    *metadata
        .pointer_mut("/attribution/grant_index")
        .ok_or("grant index")? = json!(0);
    let other = Report::new(metadata)?;
    let mut fault = f.fault(&other);
    fault.0.grant_index = 0;
    f.refuse(fault, f.body(&other)?, &other, AdmissionMismatch);
    f.refuse(f.fault(&other), f.body(&other)?, &other, AdmissionMismatch);
    Ok(())
}

#[test]
fn native_cleanup_requires_the_original_role_signer_and_request() -> TestResult {
    let f = Fixture::new(None)?;
    let report = Report::new(f.metadata())?;
    let role = AuthorityRole::Capability;
    let wrong = capability_signer(&Keypair::from_seed(&[85; 32]));
    assert_eq!(
        NativeCleanupSigner::new(&wrong, project).err(),
        Some(ReceiptSigningError::RoleMismatch { role })
    );
    let mut body = f.body(&report)?;
    let replacement = Keypair::from_seed(&[86; 32]).public_key().id();
    body.signer = replacement;
    f.refuse(f.fault(&report), body.clone(), &report, SignerKeyMismatch);
    let mut fault = f.fault(&report);
    fault.0.signer = replacement;
    f.refuse(fault, body, &report, SignerKeyMismatch);

    let mut fault = f.fault(&report);
    fault.0.request_id = "different-request";
    f.refuse(fault, f.body(&report)?, &report, AdmissionMismatch);
    let mut fault = f.fault(&report);
    let other_namespace = sha256_hex(b"other namespace");
    fault.0.namespace = &other_namespace;
    f.refuse(fault, f.body(&report)?, &report, AdmissionMismatch);

    let reject = |body| f.refuse(f.fault(&report), body, &report, AdmissionMismatch);
    let mut body = f.body(&report)?;
    body.subject = Some(f.issuer);
    reject(body);
    let mut body = f.body(&report)?;
    body.subject = None;
    reject(body);
    let mut body = f.body(&report)?;
    body.tenant_id = Some("tenant-b".into());
    reject(body);
    let mut body = f.body(&report)?;
    body.action = ToolCallAction::from_parameters(json!({"record":"different"}))?;
    reject(body);
    let mut body = f.body(&report)?;
    body.policy_hash = sha256_hex(b"other policy");
    reject(body);
    Ok(())
}

#[test]
fn native_cleanup_binds_the_exact_original_canonical_fault_report() -> TestResult {
    let f = Fixture::new(None)?;
    let original = Report::new(f.metadata())?;
    let mut changed = f.metadata();
    *changed
        .pointer_mut("/chio_runtime/pre_dispatch_cleanup_faults/0/hold_ids/0")
        .ok_or("reserved lease")? = json!("lease-b");
    let other = Report::new(changed)?;
    assert_ne!(original.hash, other.hash);
    f.refuse(
        f.fault(&original),
        f.body(&original)?,
        &other,
        ReceiptSigningError::ContentHashMismatch {
            recomputed: other.hash.clone(),
            claimed: original.hash.clone(),
        },
    );
    let mut body = f.body(&original)?;
    body.metadata = Some(other.metadata.clone());
    f.refuse(f.fault(&original), body, &original, AdmissionMismatch);
    // Even a mutually consistent body, hash and handle cannot replace the host's report.
    f.refuse(
        f.fault(&original),
        f.body(&other)?,
        &other,
        AdmissionMismatch,
    );
    Ok(())
}

#[test]
fn native_cleanup_requires_the_original_signed_session_when_bound() -> TestResult {
    let session = CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: TENANT.into(),
        lineage_id: "lineage-a".into(),
        session_id: "session-a".into(),
        principal_id: subject_key().to_hex(),
        isolation_epoch_id: "epoch-a".into(),
        context_generation: 1,
        workload_id: "workload-a".into(),
        server_id: SERVER.into(),
        workload_signer_public_key: Keypair::from_seed(&[84; 32]).public_key().to_text(),
    };
    let f = Fixture::new(Some(&session))?;
    let report = Report::new(f.metadata())?;
    f.refuse(
        f.fault(&report),
        f.body(&report)?,
        &report,
        AdmissionMismatch,
    );
    let mut changed = session.clone();
    changed.context_generation += 1;
    changed.validate()?;
    let mut fault = f.fault(&report);
    fault.0.security_binding = Some(changed);
    f.refuse(fault, f.body(&report)?, &report, AdmissionMismatch);
    let mut fault = f.fault(&report);
    fault.0.security_binding = Some(session);
    let receipt = f
        .sign(fault, f.body(&report)?, &report)
        .map_err(|e| format!("{e:?}"))?;
    assert!(receipt.verify_signature_for_subject(&f.receipt_pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}
