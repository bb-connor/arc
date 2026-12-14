//! Trusted receipt relay must bind both the independent receipt ID and the
//! subject and operation that passed evaluation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_core_types::{
    capability::{
        attenuation::{scope_hash, ScopeHash},
        features::CapabilityNegotiation,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{
        sha256_hex, AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner, Signer, SigningMessage,
        SigningOutcome,
    },
    receipt::{
        body::{prepare_receipt_body_for_signing, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
        kinds::TrustLevel,
    },
};
use chio_kernel_core::{
    evaluate_for_receipt, CapabilityEvidenceContext, CapabilityFeatureContext, EvaluateInput,
    EvaluationVerdict, FixedClock, Guard, GuardContext, GuardEvidenceDeclaration, KernelCoreError,
    NoopBudgetRegistry, PortableToolCallRequest, ReceiptAdmission, ReceiptOperation, ReceiptSigner,
    ReceiptSigningError, Verdict,
};
use serde_json::json;

#[path = "support/charged.rs"]
mod charged;
#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REQUEST: &str = "request-a";
const TENANT: &str = "tenant-a";
const OPERATION: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

#[derive(Default)]
struct CountingGuard(AtomicUsize);

impl Guard for CountingGuard {
    fn name(&self) -> &str {
        "admission-allow"
    }

    fn evidence_declaration(&self) -> GuardEvidenceDeclaration {
        GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Verdict::Allow)
    }
}

struct CountingSigner {
    key: Keypair,
    calls: AtomicUsize,
    reads: AtomicUsize,
}

impl Signer for CountingSigner {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Signer::sign(&self.key, message)
    }
}

struct Relay {
    request: PortableToolCallRequest,
    capability: CapabilityToken,
    keys: PinnedRoleKeys,
    issuer: KeyId,
    root: ScopeHash,
    subject: KeyId,
    receipt_key: PublicKey,
    backend: Arc<CountingSigner>,
    role: RoleSigner,
    guard: CountingGuard,
}

impl Relay {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[11; 32]);
        let subject = Keypair::from_seed(&[12; 32]).public_key().id();
        let backend = Arc::new(CountingSigner {
            key: Keypair::from_seed(&[13; 32]),
            calls: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        });
        let receipt_key = backend.key.public_key();
        let request = PortableToolCallRequest {
            request_id: REQUEST.into(),
            server_id: "server-a".into(),
            tool_name: "echo".into(),
            agent_id: subject.to_hex(),
            arguments: json!({"message": "hello"}),
        };
        // The first grant does not cover this request. A projection that
        // silently defaults to index zero must be rejected.
        let matching = ToolGrant {
            server_id: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let scope = ChioScope {
            grants: vec![
                ToolGrant {
                    tool_name: "other".into(),
                    ..matching.clone()
                },
                matching,
            ],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "receipt-admission".into(),
                issuer: issuer.public_key().id(),
                subject,
                scope,
                issued_at: 90,
                expires_at: 110,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &capability_signer(&issuer),
        )?;
        Ok(Self {
            request,
            capability,
            keys: PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()])
                .with(AuthorityRole::Receipt, [receipt_key.clone()]),
            issuer: issuer.public_key().id(),
            root,
            subject,
            receipt_key,
            role: RoleSigner::new(AuthorityRole::Receipt, backend.clone()),
            backend,
            guard: CountingGuard::default(),
        })
    }

    fn operation(&self) -> ReceiptOperation<'static> {
        ReceiptOperation {
            request_id: REQUEST,
            tenant_id: Some(TENANT),
            operation_id: Some(OPERATION),
            signer: self.receipt_key.id(),
        }
    }

    fn evaluate(
        &self,
        operation: ReceiptOperation<'_>,
    ) -> Result<(EvaluationVerdict, Option<ReceiptAdmission>), ReceiptSigningError> {
        let peer = CapabilityNegotiation::default();
        let root = |id: &KeyId| (*id == self.issuer).then(|| self.root.clone());
        evaluate_for_receipt(
            EvaluateInput {
                request: &self.request,
                capability: &self.capability,
                keys: &self.keys,
                clock: &FixedClock::new(100),
                guards: &[&self.guard],
                session_filesystem_roots: None,
            },
            CapabilityEvidenceContext {
                features: CapabilityFeatureContext {
                    peer: &peer,
                    direct_root: None,
                },
                ancestors: &[],
            },
            &root,
            &mut NoopBudgetRegistry,
            operation,
        )
    }

    fn admit(&self, operation: ReceiptOperation<'_>) -> TestResult<ReceiptAdmission> {
        let (verdict, admission) = self.evaluate(operation).map_err(|e| format!("{e:?}"))?;
        assert!(verdict.is_allow(), "{:?}", verdict.reason);
        assert_eq!(verdict.matched_grant_index, Some(1));
        assert_eq!(
            verdict.verified.as_ref().map(|v| v.subject()),
            Some(self.subject)
        );
        admission.ok_or_else(|| "allowed request lacked a receipt admission".into())
    }

    fn body(&self) -> TestResult<ChioReceiptBody> {
        Ok(ChioReceiptBody {
            id: "relay-nonce-a".into(),
            timestamp: 100,
            capability_id: self.capability.id.clone(),
            tool_server: self.request.server_id.clone(),
            tool_name: self.request.tool_name.clone(),
            action: ToolCallAction::from_parameters(self.request.arguments.clone())?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: vec![],
            content_hash: sha256_hex(br#"{"message":"hello"}"#),
            policy_hash: sha256_hex(b"policy-a"),
            evidence: vec![],
            metadata: Some(json!({
                "receipt_context": {"request_id": REQUEST},
                "admission_operation": {"request_id": REQUEST, "operation_id": OPERATION},
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: Some(TENANT.into()),
            signer: self.receipt_key.id(),
            subject: Some(self.subject),
        })
    }

    fn assert_signed(&self, operation: ReceiptOperation<'_>, body: ChioReceiptBody) -> TestResult {
        let expected = prepare_receipt_body_for_signing(body.clone())?;
        assert_ne!(expected.id, body.id);
        let signer = ReceiptSigner::new(&self.role).map_err(|e| format!("{e:?}"))?;
        let before = self.backend.calls.load(Ordering::SeqCst);
        let receipt = self
            .admit(operation)?
            .sign_relayed(body, &signer, &expected.id)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(self.backend.calls.load(Ordering::SeqCst), before + 1);
        assert_eq!(receipt.id, expected.id);
        assert_eq!(receipt.metadata, expected.metadata);
        if expected
            .metadata
            .as_ref()
            .and_then(|m| m.get("financial"))
            .is_some()
        {
            let charge = receipt
                .financial_metadata()
                .ok_or("unreadable stored charge")?;
            assert_eq!(charge.grant_index, 1);
            assert_eq!(charge.delegation_depth, 0);
            assert_eq!(charge.root_budget_holder, self.issuer.to_hex());
        }
        assert_eq!(receipt.subject, Some(self.subject));
        assert!(receipt.verify_signature_for_subject(&self.receipt_key, &self.subject)?);
        Ok(())
    }

    fn assert_refused(
        &self,
        operation: ReceiptOperation<'_>,
        body: ChioReceiptBody,
        expected_id: &str,
    ) -> TestResult {
        let signer = ReceiptSigner::new(&self.role).map_err(|e| format!("{e:?}"))?;
        let before = self.backend.calls.load(Ordering::SeqCst);
        let reads = self.backend.reads.load(Ordering::SeqCst);
        let result = self
            .admit(operation)?
            .sign_relayed(body, &signer, expected_id);
        assert!(
            matches!(&result, Err(ReceiptSigningError::AdmissionMismatch)),
            "{result:?}"
        );
        assert_eq!(self.backend.calls.load(Ordering::SeqCst), before);
        assert_eq!(self.backend.reads.load(Ordering::SeqCst), reads);
        Ok(())
    }
}

#[test]
fn trusted_relay_signs_the_nonce_bound_durable_receipt_for_the_verified_subject() -> TestResult {
    let relay = Relay::new()?;
    relay.assert_signed(relay.operation(), relay.body()?)
}

#[test]
fn trusted_relay_refuses_missing_or_forged_subject_even_with_a_recomputed_id() -> TestResult {
    let relay = Relay::new()?;
    let foreign = Keypair::from_seed(&[14; 32]).public_key().id();
    assert_ne!(foreign, relay.subject);
    let original = relay.body()?;
    let expected = prepare_receipt_body_for_signing(original.clone())?.id;
    for subject in [None, Some(foreign)] {
        let mut body = original.clone();
        body.subject = subject;
        // A relay must never silently repair the subject, even if that
        // repair would reproduce the trusted producer's original ID.
        let recalculated = prepare_receipt_body_for_signing(body.clone())?.id;
        assert_ne!(recalculated, expected);
        relay.assert_refused(relay.operation(), body.clone(), &expected)?;
        relay.assert_refused(relay.operation(), body, &recalculated)?;
    }
    Ok(())
}

#[test]
fn trusted_relay_refuses_metadata_content_or_nonce_drift_under_the_original_id() -> TestResult {
    let relay = Relay::new()?;
    let original = relay.body()?;
    let expected = prepare_receipt_body_for_signing(original.clone())?.id;
    let mut metadata = original.clone();
    metadata.metadata.as_mut().ok_or("missing metadata")?["receipt_context"]["session_id"] =
        json!("session-b");
    let mut content = original.clone();
    content.content_hash = sha256_hex(b"changed");
    let mut nonce = original.clone();
    nonce.id = "relay-nonce-b".into();
    let foreign = prepare_receipt_body_for_signing(nonce.clone())?.id;
    for changed in [metadata, content, nonce] {
        assert_ne!(
            prepare_receipt_body_for_signing(changed.clone())?.id,
            expected
        );
        relay.assert_refused(relay.operation(), changed, &expected)?;
    }
    // Reversing the two nonce-bound IDs must also fail.
    assert_ne!(expected, foreign);
    relay.assert_refused(relay.operation(), original, &foreign)
}

#[test]
fn durable_relay_requires_both_request_ids_and_the_admitted_operation() -> TestResult {
    let relay = Relay::new()?;
    let other_operation = "f".repeat(64);
    for metadata in [
        json!({
            "receipt_context": {"request_id": "request-b"},
            "admission_operation": {"request_id": REQUEST, "operation_id": OPERATION}
        }),
        json!({
            "receipt_context": {"request_id": REQUEST},
            "admission_operation": {"request_id": "request-b", "operation_id": OPERATION}
        }),
        json!({
            "receipt_context": {"request_id": REQUEST},
            "admission_operation": {"request_id": REQUEST, "operation_id": other_operation}
        }),
        json!({"receipt_context": {"request_id": REQUEST}}),
        json!({"admission_operation": {"request_id": REQUEST, "operation_id": OPERATION}}),
    ] {
        let mut body = relay.body()?;
        body.metadata = Some(metadata);
        let id = prepare_receipt_body_for_signing(body.clone())?.id;
        relay.assert_refused(relay.operation(), body, &id)?;
    }
    Ok(())
}

#[test]
fn portable_relay_refuses_an_injected_durable_operation() -> TestResult {
    let relay = Relay::new()?;
    let portable = ReceiptOperation {
        operation_id: None,
        ..relay.operation()
    };
    let mut body = relay.body()?;
    let id = prepare_receipt_body_for_signing(body.clone())?.id;
    relay.assert_refused(portable, body.clone(), &id)?;
    body.metadata = Some(json!({"receipt_context": {"request_id": REQUEST}}));
    relay.assert_signed(portable, body)
}

#[test]
fn relay_refuses_an_unqualified_protocol_outbox_even_with_a_matching_operation() -> TestResult {
    let relay = Relay::new()?;
    for operation in [
        relay.operation(),
        ReceiptOperation {
            operation_id: None,
            ..relay.operation()
        },
    ] {
        let mut body = relay.body()?;
        if operation.operation_id.is_none() {
            body.metadata = Some(json!({"receipt_context": {"request_id": REQUEST}}));
        }
        let metadata = body.metadata.as_mut().ok_or("missing test metadata")?;
        metadata["protocol_admission"] =
            json!({"admission_operation": {"operation_id": OPERATION}});
        let id = prepare_receipt_body_for_signing(body.clone())?.id;
        relay.assert_refused(operation, body, &id)?;
    }
    Ok(())
}

#[test]
fn portable_relay_cannot_claim_native_evaluation_metadata() -> TestResult {
    let relay = Relay::new()?;
    for (field, value) in [
        ("evaluation_id", "other-evaluation".into()),
        ("request_namespace_digest", sha256_hex(b"other-namespace")),
    ] {
        let mut body = relay.body()?;
        let metadata = body.metadata.as_mut().ok_or("missing metadata")?;
        metadata["receipt_context"][field] = json!(value);
        let id = prepare_receipt_body_for_signing(body.clone())?.id;
        relay.assert_refused(relay.operation(), body, &id)?;
    }
    Ok(())
}

#[test]
fn invalid_receipt_operation_is_refused_before_guards() -> TestResult {
    let relay = Relay::new()?;
    let valid = relay.operation();
    let uppercase = OPERATION.to_ascii_uppercase();
    let non_hex = "g".repeat(64);
    for invalid in [
        ReceiptOperation {
            request_id: "request-b",
            ..valid
        },
        ReceiptOperation {
            tenant_id: Some(" "),
            ..valid
        },
        ReceiptOperation {
            tenant_id: Some(" tenant-a"),
            ..valid
        },
        ReceiptOperation {
            operation_id: Some(&OPERATION[..63]),
            ..valid
        },
        ReceiptOperation {
            operation_id: Some(&uppercase),
            ..valid
        },
        ReceiptOperation {
            operation_id: Some(&non_hex),
            ..valid
        },
    ] {
        assert!(
            matches!(
                relay.evaluate(invalid),
                Err(ReceiptSigningError::AdmissionMismatch)
            ),
            "{invalid:?}"
        );
        assert_eq!(relay.guard.0.load(Ordering::SeqCst), 0);
    }
    relay.assert_signed(valid, relay.body()?)?;
    assert_eq!(relay.guard.0.load(Ordering::SeqCst), 1);
    Ok(())
}

fn attributed_body(relay: &Relay) -> TestResult<ChioReceiptBody> {
    let mut body = relay.body()?;
    // The second grant is the only match.
    body.metadata.as_mut().ok_or("missing relay metadata")?["attribution"] = json!({
        "subject_key": relay.subject.to_hex(),
        "issuer_key": relay.issuer.to_hex(),
        "delegation_depth": 0,
        "grant_index": 1,
    });
    Ok(body)
}

fn assert_projection_refused(relay: &Relay, body: ChioReceiptBody) -> TestResult {
    // Use the ID of this exact proposal. An ID mismatch must not explain the refusal.
    let id = prepare_receipt_body_for_signing(body.clone())?.id;
    relay.assert_refused(relay.operation(), body, &id)
}

#[test]
fn trusted_relay_checks_each_attribution_field_even_with_a_recomputed_id() -> TestResult {
    let relay = Relay::new()?;
    assert_ne!(relay.subject, relay.issuer);
    let original = attributed_body(&relay)?;
    relay.assert_signed(relay.operation(), original.clone())?;

    for (field, replacement) in [
        ("subject_key", json!(relay.issuer.to_hex())),
        ("issuer_key", json!(relay.subject.to_hex())),
        ("delegation_depth", json!(1)),
        ("grant_index", json!(0)),
    ] {
        let mut changed = original.clone();
        changed.metadata.as_mut().ok_or("missing relay metadata")?["attribution"][field] =
            replacement;
        assert_projection_refused(&relay, changed)?;

        let mut partial = original.clone();
        partial.metadata.as_mut().ok_or("missing relay metadata")?["attribution"]
            .as_object_mut()
            .ok_or("missing attribution object")?
            .remove(field)
            .ok_or("missing original field")?;
        assert_projection_refused(&relay, partial)?;
    }
    Ok(())
}

#[test]
fn trusted_relay_refuses_invalid_attribution_despite_valid_financial_grant() -> TestResult {
    let relay = Relay::new()?;
    let mut original = attributed_body(&relay)?;
    original.metadata.as_mut().ok_or("missing relay metadata")?["financial"] =
        charged::block(relay.issuer, 1, 0);
    relay.assert_signed(relay.operation(), original.clone())?;

    for malformed in [
        json!(null),
        json!({}),
        json!([relay.subject.to_hex(), relay.issuer.to_hex(), 0, 0]),
    ] {
        let mut changed = original.clone();
        changed.metadata.as_mut().ok_or("missing relay metadata")?["attribution"] = malformed;
        assert_projection_refused(&relay, changed)?;
    }
    for (field, value) in [
        ("principal_id", json!("unverified-principal")),
        ("delegation_depth", json!("0")),
        ("delegation_depth", json!(u64::from(u32::MAX) + 1)),
        ("grant_index", json!(null)),
        ("grant_index", json!(0)),
    ] {
        let mut changed = original.clone();
        changed.metadata.as_mut().ok_or("missing relay metadata")?["attribution"][field] = value;
        assert_projection_refused(&relay, changed)?;
    }
    Ok(())
}

#[test]
fn trusted_relay_binds_financial_grant_with_and_without_attribution() -> TestResult {
    let relay = Relay::new()?;
    for mut original in [relay.body()?, attributed_body(&relay)?] {
        original.metadata.as_mut().ok_or("missing relay metadata")?["financial"] =
            charged::block(relay.issuer, 1, 0);
        relay.assert_signed(relay.operation(), original.clone())?;

        for financial in [
            charged::block(relay.issuer, 0, 0),
            charged::block(relay.issuer, 1, 1),
            charged::block(relay.subject, 1, 0),
            json!({"grant_index": 1, "cost_charged": 7}),
            json!({"grant_index": u64::from(u32::MAX) + 1}),
            json!({"grant_index": "1"}),
            json!({"grant_index": null}),
            json!({"cost_charged": 7}),
            json!([0]),
            json!(null),
        ] {
            let mut changed = original.clone();
            changed.metadata.as_mut().ok_or("missing relay metadata")?["financial"] = financial;
            assert_projection_refused(&relay, changed)?;
        }
    }
    Ok(())
}
