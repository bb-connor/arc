//! Ordinary post-dispatch faults may cancel only the invocation reserved before dispatch.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use chio_core_types::{
    capability::{
        attenuation::scope_hash,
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
        kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
        signing::{ReceiptSigningHandle, CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY},
    },
};
use chio_kernel_core::{
    scope::resolve_matching_grants,
    verify_capability_full, FixedClock, MatchedGrant, NativeCancellationAdmission,
    NativeCancellationBinding, NativeCancellationPayment, NativeCancellationSigner,
    NoopBudgetRegistry,
    ReceiptSigningError::{self, AdmissionMismatch, ContentHashMismatch, SignerKeyMismatch},
    VerifiedCapability,
};
use serde_json::{json, Value};

#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const START_MS: u64 = 100_875;
const START: u64 = START_MS / 1_000;
const REQUEST: &str = "request-cancel";
const TENANT: &str = "tenant-a";
const EVALUATION: &str = "evaluation-a";
const SERVER: &str = "records";
const TOOL: &str = "update";
const NONCE: &str = "reserved-fault-nonce";
const NULL: &[u8] = b"null";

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

struct Fixture {
    verified: VerifiedCapability,
    subject: KeyId,
    pin: PublicKey,
    backend: Arc<CountedKey>,
    namespace: String,
    policy: String,
    arguments: Value,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[91; 32]);
        let issuer_id = issuer.public_key().id();
        let subject = Keypair::from_seed(&[92; 32]).public_key().id();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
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
        let token = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "capability-cancel".into(),
                issuer: issuer_id,
                subject,
                scope,
                issued_at: 90,
                expires_at: 110,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &capability_signer(&issuer),
        )?;
        let verified = verify_capability_full(
            &token,
            &keys,
            &FixedClock::new(START),
            &CapabilityNegotiation::v1_default(),
            &|id: &KeyId| (*id == issuer_id).then(|| root.clone()),
            &mut NoopBudgetRegistry,
        )
        .map_err(|e| format!("{e:?}"))?;
        assert_eq!(verified.issuer(), issuer_id);
        assert_eq!(verified.subject(), subject);
        let backend = Arc::new(CountedKey {
            key: Keypair::from_seed(&[93; 32]),
            calls: AtomicUsize::new(0),
        });
        Ok(Self {
            verified,
            subject,
            pin: backend.key.public_key(),
            backend,
            namespace: sha256_hex(b"original namespace"),
            policy: sha256_hex(b"original policy"),
            arguments: json!({"record":"a"}),
        })
    }

    fn binding(&self) -> NativeCancellationBinding<'_> {
        NativeCancellationBinding {
            verified: &self.verified,
            signer: self.pin.id(),
            request_id: REQUEST,
            tenant_id: Some(TENANT),
            namespace: &self.namespace,
            evaluation_id: EVALUATION,
            policy_hash: &self.policy,
            server_id: SERVER,
            tool_name: TOOL,
            arguments: &self.arguments,
            grant_index: 1,
            security_binding: None,
            payment: None,
            governed_request: None,
            budget_authority: None,
            started_at_ms: START_MS,
        }
    }

    fn selected(&self, tool: &str) -> TestResult<MatchedGrant<'_>> {
        let matches = resolve_matching_grants(self.verified.scope(), tool, SERVER, &self.arguments)
            .map_err(|e| format!("{e:?}"))?;
        let [matched] = matches.as_slice() else {
            return Err("expected one verified grant".into());
        };
        Ok(*matched)
    }

    fn template(&self) -> TestResult<ChioReceiptBody> {
        Ok(ChioReceiptBody {
            id: NONCE.into(),
            timestamp: 0,
            capability_id: self.verified.id().into(),
            tool_server: SERVER.into(),
            tool_name: TOOL.into(),
            action: ToolCallAction::from_parameters(self.arguments.clone())?,
            decision: Some(Decision::Cancelled {
                reason: "post-effect finalization failed; output withheld".into(),
            }),
            receipt_kind: ReceiptKind::MediatedDecision,
            boundary_class: BoundaryClass::Prevent,
            observation_outcome: None,
            tool_origin: ToolOrigin::CallerExecuted,
            redaction_mode: RedactionMode::None,
            actor_chain: vec![],
            content_hash: sha256_hex(NULL),
            policy_hash: self.policy.clone(),
            evidence: vec![],
            metadata: Some(json!({
                "attribution": {
                    "issuer_key": self.verified.issuer().to_hex(), "subject_key": self.subject.to_hex(),
                    "grant_index": 1, "delegation_depth": 0
                },
                "receipt_context": {
                    "request_id": REQUEST, "request_namespace_digest": self.namespace,
                    "evaluation_id": EVALUATION
                },
                "chio_runtime": {
                    "identity_disposition": "terminal", "evaluation_started_at": START_MS,
                    "post_effect_fault": {
                        "step": "drop", "code": "CHIO-KERNEL-POST-EFFECT-DROP",
                        "original_receipt_id": null
                    }
                }
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: Some(TENANT.into()),
            signer: self.pin.id(),
            subject: Some(self.subject),
        })
    }

    fn admit(&self, body: &ChioReceiptBody) -> TestResult<NativeCancellationAdmission> {
        NativeCancellationAdmission::from_native_match(self.binding(), self.selected(TOOL)?, body)
            .map_err(|e| format!("{e:?}").into())
    }

    fn sign(
        &self,
        admission: &NativeCancellationAdmission,
        body: ChioReceiptBody,
        content: &[u8],
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        let signer = RoleSigner::new(AuthorityRole::Receipt, self.backend.clone());
        NativeCancellationSigner::new(&signer, project)?.sign_with_handle(
            Dropped(admission),
            body,
            ReceiptSigningHandle::from_content_preimage(content.to_vec()),
        )
    }

    #[track_caller]
    fn refuse(
        &self,
        admission: &NativeCancellationAdmission,
        body: ChioReceiptBody,
        content: &[u8],
        expected: ReceiptSigningError,
    ) {
        assert_eq!(self.sign(admission, body, content).err(), Some(expected));
        assert_eq!(self.backend.calls.load(Ordering::SeqCst), 0);
    }

    fn refuse_both(
        &self,
        admission: &NativeCancellationAdmission,
        mut body: ChioReceiptBody,
    ) -> TestResult {
        assert_eq!(
            NativeCancellationAdmission::from_native_match(
                self.binding(),
                self.selected(TOOL)?,
                &body
            )
            .err(),
            Some(AdmissionMismatch)
        );
        body.timestamp = START;
        self.refuse(admission, body, NULL, AdmissionMismatch);
        Ok(())
    }
}

// The host moves a fault into each attempt. The caller supplies no replacement binding.
struct Dropped<'a>(&'a NativeCancellationAdmission);

fn project(fault: Dropped<'_>) -> Result<&NativeCancellationAdmission, ReceiptSigningError> {
    Ok(fault.0)
}

fn replace(body: &mut ChioReceiptBody, pointer: &str, value: Value) -> TestResult {
    *body
        .metadata
        .as_mut()
        .and_then(|m| m.pointer_mut(pointer))
        .ok_or("missing template field")? = value;
    Ok(())
}

#[test]
fn native_cancellation_signs_the_reserved_body_and_original_nonce() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let admission = f.admit(&body)?;
    body.timestamp = START;
    let expected = prepare_receipt_body_for_signing(body.clone())?;
    let receipt = f
        .sign(&admission, body, NULL)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    assert!(receipt.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(
        canonical_json_bytes(&receipt.body())?,
        canonical_json_bytes(&expected)?
    );
    assert_eq!(
        receipt
            .metadata
            .as_ref()
            .and_then(|m| m.get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY))
            .and_then(Value::as_str),
        Some(NONCE)
    );
    Ok(())
}

#[test]
fn native_cancellation_refuses_allow_and_identity_swaps() -> TestResult {
    let f = Fixture::new()?;
    let admission = f.admit(&f.template()?)?;
    let mut body = f.template()?;
    body.decision = Some(Decision::Allow);
    f.refuse_both(&admission, body)?;
    let mut body = f.template()?;
    let other = Keypair::from_seed(&[94; 32]).public_key().id();
    body.subject = Some(other);
    replace(&mut body, "/attribution/subject_key", json!(other.to_hex()))?;
    f.refuse_both(&admission, body)?;
    let mut body = f.template()?;
    body.tenant_id = Some("tenant-b".into());
    f.refuse_both(&admission, body)?;
    // Keep the reserved body intact and replace only the signing authority.
    let mut body = f.template()?;
    body.timestamp = START;
    let rotated = Arc::new(CountedKey {
        key: Keypair::from_seed(&[95; 32]),
        calls: AtomicUsize::new(0),
    });
    let original = f.backend.clone();
    let rotated_fixture = Fixture {
        backend: rotated,
        ..f
    };
    rotated_fixture.refuse(&admission, body, NULL, SignerKeyMismatch);
    assert_eq!(original.calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn native_cancellation_requires_the_original_verified_grant() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let admission = f.admit(&body)?;
    let selected = f.selected(TOOL)?;
    let copied = ToolGrant::clone(selected.grant);
    let detached = MatchedGrant {
        grant: &copied,
        ..selected
    };
    assert_eq!(
        NativeCancellationAdmission::from_native_match(f.binding(), detached, &body).err(),
        Some(AdmissionMismatch)
    );
    replace(&mut body, "/attribution/grant_index", json!(0))?;
    let mut wrong = f.binding();
    wrong.grant_index = 0;
    assert_eq!(
        NativeCancellationAdmission::from_native_match(wrong, f.selected("read")?, &body).err(),
        Some(AdmissionMismatch)
    );
    f.refuse_both(&admission, body)
}

#[test]
fn native_cancellation_freezes_request_attribution_and_fault_metadata() -> TestResult {
    let f = Fixture::new()?;
    let admission = f.admit(&f.template()?)?;
    for (pointer, value) in [
        ("/receipt_context/request_id", json!("other")),
        (
            "/receipt_context/request_namespace_digest",
            json!(sha256_hex(b"other")),
        ),
        ("/receipt_context/evaluation_id", json!("other")),
        ("/attribution/issuer_key", json!(f.subject.to_hex())),
        ("/attribution/delegation_depth", json!(1)),
        ("/chio_runtime/identity_disposition", json!("pending")),
        ("/chio_runtime/evaluation_started_at", json!(START_MS + 1)),
        ("/chio_runtime/post_effect_fault/code", json!("other")),
        ("/chio_runtime/post_effect_fault/step", json!("other")),
        (
            "/chio_runtime/post_effect_fault/original_receipt_id",
            json!(sha256_hex(b"other receipt")),
        ),
    ] {
        let mut body = f.template()?;
        replace(&mut body, pointer, value)?;
        f.refuse_both(&admission, body)?;
    }
    Ok(())
}

#[test]
fn native_cancellation_refuses_a_new_nonce_or_earlier_clock() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let admission = f.admit(&body)?;
    let mut empty = body.clone();
    empty.id.clear();
    assert_eq!(
        NativeCancellationAdmission::from_native_match(f.binding(), f.selected(TOOL)?, &empty)
            .err(),
        Some(AdmissionMismatch)
    );
    body.timestamp = START - 1;
    f.refuse(&admission, body.clone(), NULL, AdmissionMismatch);
    body.timestamp = START + 1;
    let mut replaced = body.clone();
    replaced.id = "replacement-nonce".into();
    f.refuse(&admission, replaced, NULL, AdmissionMismatch);
    let receipt = f
        .sign(&admission, body, NULL)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(receipt.timestamp, START + 1);
    assert!(receipt.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn native_cancellation_requires_the_literal_null_preimage_even_if_rehashed() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let admission = f.admit(&body)?;
    body.timestamp = START;
    let other = b"null\n";
    f.refuse(
        &admission,
        body.clone(),
        other,
        ContentHashMismatch {
            recomputed: sha256_hex(other),
            claimed: sha256_hex(NULL),
        },
    );
    body.content_hash = sha256_hex(other);
    f.refuse(&admission, body, other, AdmissionMismatch);
    let mut template = f.template()?;
    template.content_hash = sha256_hex(other);
    assert_eq!(
        NativeCancellationAdmission::from_native_match(f.binding(), f.selected(TOOL)?, &template)
            .err(),
        Some(AdmissionMismatch)
    );
    Ok(())
}

#[test]
fn native_cancellation_requires_and_freezes_the_retained_payment_reference() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let unpaid = f.admit(&body)?;
    let mut binding = f.binding();
    binding.payment = Some(NativeCancellationPayment::Held("payment-a"));
    body.metadata
        .as_mut()
        .and_then(Value::as_object_mut)
        .ok_or("metadata")?
        .insert(
            "financial".into(),
            json!({
                "payment_reference": "payment-a", "payment_authorization_retained": true
            }),
        );
    f.refuse_both(&unpaid, body.clone())?;
    let mut wrong = f.binding();
    wrong.payment = Some(NativeCancellationPayment::Held("payment-b"));
    assert_eq!(
        NativeCancellationAdmission::from_native_match(wrong, f.selected(TOOL)?, &body).err(),
        Some(AdmissionMismatch)
    );
    let paid = NativeCancellationAdmission::from_native_match(binding, f.selected(TOOL)?, &body)
        .map_err(|e| format!("{e:?}"))?;
    body.timestamp = START;
    for (pointer, value) in [
        ("/financial/payment_reference", json!("payment-b")),
        ("/financial/payment_authorization_retained", json!(false)),
    ] {
        let mut changed = body.clone();
        replace(&mut changed, pointer, value)?;
        f.refuse(&paid, changed, NULL, AdmissionMismatch);
    }
    let receipt = f.sign(&paid, body, NULL).map_err(|e| format!("{e:?}"))?;
    assert!(receipt.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn cancellation_distinguishes_an_authorized_hold_from_a_terminal_budget_claim() -> TestResult {
    let f = Fixture::new()?;
    let hold = json!({
        "hold_id":"hold-1","guarantee_level":"local","metering_profile":"fixture",
        "authority_profile":"test","cleanup_custody":"fresh",
        "authorize":{"exposure_units":2,"committed_cost_units_after":3},
        "invocation_capture":{"invocation_count_after":1,"budget_commit_index":2}
    });
    let base = f.template()?;
    let plain = f.admit(&base)?;
    let mut body = base.clone();
    body.metadata.as_mut().ok_or("metadata")?["budget_authority"] = hold.clone();
    f.refuse_both(&plain, body.clone())?;
    let authorize = |record: &Value, template: &ChioReceiptBody| -> TestResult<_> {
        let mut binding = f.binding();
        binding.budget_authority = Some(record);
        Ok(NativeCancellationAdmission::from_native_match(
            binding,
            f.selected(TOOL)?,
            template,
        ))
    };
    assert_eq!(authorize(&hold, &base)?.err(), Some(AdmissionMismatch));
    let paid = authorize(&hold, &body)?.map_err(|e| format!("{e:?}"))?;
    for (path, replacement) in [
        ("/hold_id", json!("other")),
        ("/terminal", Value::Null),
        (
            "/terminal",
            json!({"disposition":"settled","exposure_units":2,
            "realized_spend_units":2,"committed_cost_units_after":3}),
        ),
        ("/mediated_spend", json!({"profile":"other"})),
        ("/authorize/terminal", json!("settled")),
        ("/invocation_capture/terminal", json!("settled")),
    ] {
        let mut claimed = hold.clone();
        let (parent, key) = path.rsplit_once('/').ok_or("path")?;
        claimed.pointer_mut(parent).ok_or("binding")?[key] = replacement;
        let mut changed = body.clone();
        replace(&mut changed, "/budget_authority", claimed.clone())?;
        assert_eq!(authorize(&hold, &changed)?.err(), Some(AdmissionMismatch));
        if path != "/hold_id" {
            assert_eq!(
                authorize(&claimed, &changed)?.err(),
                Some(AdmissionMismatch)
            );
        }
        changed.timestamp = START;
        f.refuse(&paid, changed, NULL, AdmissionMismatch);
    }
    body.timestamp = START;
    let signed = f.sign(&paid, body, NULL).map_err(|e| format!("{e:?}"))?;
    assert!(signed.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn cancellation_retains_only_the_original_governed_projection() -> TestResult {
    let f = Fixture::new()?;
    let intent = json!({
        "intent_id":"intent-a","intent_hash":sha256_hex(b"intent-a"),"purpose":"observe",
        "server_id":SERVER,"tool_name":TOOL
    });
    let base = f.template()?;
    let plain = f.admit(&base)?;
    let project = |expected: &Value, body: &ChioReceiptBody| -> TestResult<_> {
        let mut binding = f.binding();
        binding.governed_request = Some(expected);
        Ok(NativeCancellationAdmission::from_native_match(
            binding,
            f.selected(TOOL)?,
            body,
        ))
    };
    let mut body = base.clone();
    body.metadata.as_mut().ok_or("metadata")?["governed_transaction"] = intent.clone();
    f.refuse_both(&plain, body.clone())?;
    assert_eq!(project(&intent, &base)?.err(), Some(AdmissionMismatch));
    let proof = project(&intent, &body)?.map_err(|e| format!("{e:?}"))?;
    for (key, value) in [
        ("intent_id", json!("other")),
        ("server_id", json!("other")),
        ("tool_name", json!("other")),
        ("economic_authorization", json!({"status":"settled"})),
        ("economic_authorization", Value::Null),
        ("unrecognized", Value::Null),
    ] {
        let mut claim = intent.clone();
        claim[key] = value;
        let mut changed = body.clone();
        replace(&mut changed, "/governed_transaction", claim.clone())?;
        assert_eq!(project(&intent, &changed)?.err(), Some(AdmissionMismatch));
        if key != "intent_id" {
            assert_eq!(project(&claim, &changed)?.err(), Some(AdmissionMismatch));
        }
        changed.timestamp = START;
        f.refuse(&proof, changed, NULL, AdmissionMismatch);
    }
    let mut unpaired = base;
    unpaired.metadata.as_mut().ok_or("metadata")?["chio_runtime"]
        ["payment_credential_disposition"] = json!("retention_outcome_unknown");
    f.refuse_both(&plain, unpaired)?;
    body.timestamp = START;
    let signed = f.sign(&proof, body, NULL).map_err(|e| format!("{e:?}"))?;
    assert!(signed.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn an_observed_append_failure_can_replace_the_reserved_drop_facts() -> TestResult {
    let f = Fixture::new()?;
    let mut body = f.template()?;
    let admission = f.admit(&body)?;
    let prior = sha256_hex(b"receipt originally submitted");
    replace(
        &mut body,
        "/chio_runtime/post_effect_fault",
        json!({
            "step":"append","code":"CHIO-KERNEL-RECEIPT-APPEND",
            "original_receipt_id":prior,
        }),
    )?;
    // Only the dispatch owner can make this transition after preparation.
    assert_eq!(
        NativeCancellationAdmission::from_native_match(f.binding(), f.selected(TOOL)?, &body,)
            .err(),
        Some(AdmissionMismatch)
    );
    body.timestamp = START + 1;
    let expected = prepare_receipt_body_for_signing(body.clone())?;
    let signed = f
        .sign(&admission, body, NULL)
        .map_err(|e| format!("{e:?}"))?;
    assert!(signed.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(
        canonical_json_bytes(&signed.body())?,
        canonical_json_bytes(&expected)?
    );
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn cancellation_never_interchanges_a_hold_and_a_confirmed_prepayment() -> TestResult {
    use NativeCancellationPayment::{Held, PrepaidFinal};

    let f = Fixture::new()?;
    let mut body = f.template()?;
    let mut hold = body.clone();
    body.metadata.as_mut().ok_or("metadata")?["financial"] =
        json!({"payment_reference":"paid-a","settlement_status":"settled"});
    hold.metadata.as_mut().ok_or("metadata")?["financial"] =
        json!({"payment_reference":"paid-a","payment_authorization_retained":true});
    let capture = |proof, candidate: &ChioReceiptBody| -> TestResult<_> {
        let mut binding = f.binding();
        binding.payment = Some(proof);
        Ok(NativeCancellationAdmission::from_native_match(
            binding,
            f.selected(TOOL)?,
            candidate,
        ))
    };
    let original = PrepaidFinal("paid-a");
    assert_eq!(
        capture(Held("paid-a"), &body)?.err(),
        Some(AdmissionMismatch)
    );
    assert_eq!(capture(original, &hold)?.err(), Some(AdmissionMismatch));
    assert_eq!(
        capture(PrepaidFinal("paid-b"), &body)?.err(),
        Some(AdmissionMismatch)
    );
    let confirmed = capture(original, &body)?.map_err(|e| format!("{e:?}"))?;
    let reversible = capture(Held("paid-a"), &hold)?.map_err(|e| format!("{e:?}"))?;
    for (name, value) in [
        ("settlement_status", json!("pending")),
        ("cost_charged", json!(2)),
        ("payment_authorization_retained", json!(true)),
        ("payment_release_confirmed", json!(true)),
    ] {
        let mut changed = body.clone();
        changed.metadata.as_mut().ok_or("metadata")?["financial"][name] = value;
        assert_eq!(capture(original, &changed)?.err(), Some(AdmissionMismatch));
        changed.timestamp = START;
        f.refuse(&confirmed, changed, NULL, AdmissionMismatch);
    }
    body.timestamp = START;
    hold.timestamp = START;
    f.refuse(&confirmed, hold, NULL, AdmissionMismatch);
    f.refuse(&reversible, body.clone(), NULL, AdmissionMismatch);
    let signed = f
        .sign(&confirmed, body, NULL)
        .map_err(|e| format!("{e:?}"))?;
    assert!(signed.verify_signature_for_subject(&f.pin, &f.subject)?);
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    Ok(())
}
