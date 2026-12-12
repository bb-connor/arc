//! The native host consumes a single permit and signs only the admitted invocation.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_core_types::{
    capability::{
        attenuation::scope_hash,
        features::CapabilityNegotiation,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{
        sha256_hex, AuthorityRole, KeyId, Keypair, PublicKey, RoleSigner, Signer, SigningMessage,
        SigningOutcome,
    },
    receipt::{
        body::{prepare_receipt_body_for_signing, ChioReceipt, ChioReceiptBody},
        decision::{Decision, ToolCallAction},
        kinds::TrustLevel,
        signing::ReceiptSigningHandle,
    },
};
use chio_kernel_core::ReceiptSigningError::{AdmissionMismatch, SignerKeyMismatch};
use chio_kernel_core::{
    verify_capability, verify_capability_full, FixedClock, NativeReceiptBinding,
    NativeReceiptSigner, NoopBudgetRegistry, ReceiptSigningError, VerifiedCapability,
};
use serde_json::json;

#[path = "support/charged.rs"]
mod charged;
#[path = "support/native_binding.rs"]
mod native_binding;
#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const REQUEST: &str = "request-a";
const TENANT: &str = "tenant-a";
const SERVER: &str = "server-a";
const TOOL: &str = "echo";
const CAPABILITY: &str = "native-capability";
const OUTPUT: &[u8] = br#"{"echo":"hello"}"#;

// Private, move-only host evidence. A host that revoked the permit returns no binding.
struct Permit<'a> {
    binding: Option<NativeReceiptBinding>,
    projections: &'a AtomicUsize,
}

fn project(permit: Permit<'_>) -> Result<NativeReceiptBinding, ReceiptSigningError> {
    permit.projections.fetch_add(1, Ordering::SeqCst);
    permit.binding.ok_or(AdmissionMismatch)
}

struct CountingSigner {
    key: Keypair,
    reads: AtomicUsize,
    calls: AtomicUsize,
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

fn scope() -> ChioScope {
    let grant = |tool: &str| ToolGrant {
        server_id: SERVER.into(),
        tool_name: tool.into(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    ChioScope {
        grants: vec![grant(TOOL), grant("other")],
        ..ChioScope::default()
    }
}

struct Fixture {
    issuer: Keypair,
    keys: PinnedRoleKeys,
    root: String,
    subject: KeyId,
    receipt_key: PublicKey,
    role: RoleSigner,
    backend: Arc<CountingSigner>,
    projections: AtomicUsize,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let issuer = Keypair::from_seed(&[31; 32]);
        let backend = Arc::new(CountingSigner {
            key: Keypair::from_seed(&[32; 32]),
            reads: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        });
        let receipt_key = backend.key.public_key();
        Ok(Self {
            keys: PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]),
            issuer,
            root: scope_hash(&scope())?,
            subject: Keypair::from_seed(&[33; 32]).public_key().id(),
            receipt_key,
            role: RoleSigner::new(AuthorityRole::Receipt, backend.clone()),
            backend,
            projections: AtomicUsize::new(0),
        })
    }

    fn token_body(&self) -> CapabilityTokenBody {
        CapabilityTokenBody {
            id: CAPABILITY.into(),
            issuer: self.issuer.public_key().id(),
            subject: self.subject,
            scope: scope(),
            issued_at: 90,
            expires_at: 110,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        }
    }

    fn verify(&self, token: &CapabilityToken) -> TestResult<VerifiedCapability> {
        let issuer = self.issuer.public_key().id();
        let resolver = |id: &KeyId| (*id == issuer).then(|| self.root.clone());
        verify_capability_full(
            token,
            &self.keys,
            &FixedClock::new(100),
            &CapabilityNegotiation::v1_default(),
            &resolver,
            &mut NoopBudgetRegistry,
        )
        .map_err(|e| format!("{e:?}").into())
    }

    fn verified(&self) -> TestResult<VerifiedCapability> {
        self.verify(&CapabilityToken::sign(
            self.token_body(),
            &capability_signer(&self.issuer),
        )?)
    }

    fn binding(&self, verified: VerifiedCapability) -> TestResult<NativeReceiptBinding> {
        Ok(NativeReceiptBinding {
            verified,
            authenticated_subject: self.subject,
            signer: self.receipt_key.id(),
            request_id: REQUEST.into(),
            server_id: SERVER.into(),
            tool_name: TOOL.into(),
            capability_id: CAPABILITY.into(),
            parameter_hash: ToolCallAction::from_parameters(json!({"message":"hello"}))?
                .parameter_hash,
            policy_hash: sha256_hex(b"policy"),
            evaluation_id: "evaluation-a".into(),
            namespace: sha256_hex(b"namespace-a"),
            grant_index: 0,
            operation_id: None,
            tenant_id: Some(TENANT.into()),
            security_binding: None,
        })
    }

    fn body(&self) -> TestResult<ChioReceiptBody> {
        Ok(ChioReceiptBody {
            id: "native-nonce".into(),
            timestamp: 100,
            capability_id: CAPABILITY.into(),
            tool_server: SERVER.into(),
            tool_name: TOOL.into(),
            action: ToolCallAction::from_parameters(json!({"message":"hello"}))?,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: vec![],
            content_hash: sha256_hex(OUTPUT),
            policy_hash: sha256_hex(b"policy"),
            evidence: vec![],
            metadata: Some(json!({
                "receipt_context": {
                    "request_id": REQUEST, "evaluation_id": "evaluation-a",
                    "request_namespace_digest": sha256_hex(b"namespace-a")
                },
                "attribution": {
                    "subject_key": self.subject.to_hex(),
                    "issuer_key": self.issuer.public_key().id().to_hex(),
                    "delegation_depth": 0,
                    "grant_index": 0
                }
            })),
            trust_level: TrustLevel::Mediated,
            tenant_id: Some(TENANT.into()),
            signer: self.receipt_key.id(),
            subject: None,
        })
    }

    fn sign(
        &self,
        binding: NativeReceiptBinding,
        body: ChioReceiptBody,
    ) -> Result<ChioReceipt, ReceiptSigningError> {
        NativeReceiptSigner::new(&self.role, project)?.sign_with_handle(
            self.permit(Some(binding)),
            body,
            ReceiptSigningHandle::from_content_preimage(OUTPUT.to_vec()),
        )
    }

    fn permit(&self, binding: Option<NativeReceiptBinding>) -> Permit<'_> {
        Permit {
            binding,
            projections: &self.projections,
        }
    }

    fn projections(&self) -> usize {
        self.projections.load(Ordering::SeqCst)
    }

    fn key_reads(&self) -> usize {
        self.backend.reads.load(Ordering::SeqCst)
    }

    fn calls(&self) -> usize {
        self.backend.calls.load(Ordering::SeqCst)
    }

    #[track_caller]
    fn refuse(
        &self,
        binding: NativeReceiptBinding,
        body: ChioReceiptBody,
        expected: ReceiptSigningError,
    ) {
        assert_eq!(self.sign(binding, body).err(), Some(expected));
        assert_eq!(self.calls(), 0);
    }
}

#[test]
fn native_receipt_signs_the_verified_invocation_once() -> TestResult {
    let f = Fixture::new()?;
    let body = f.body()?;
    let mut expected = body.clone();
    expected.subject = Some(f.subject);
    let expected = prepare_receipt_body_for_signing(expected)?;
    let signed = f
        .sign(f.binding(f.verified()?)?, body)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(f.calls(), 1);
    assert_eq!(f.projections(), 1);
    assert!(f.key_reads() > 0);
    assert_eq!(signed.id, expected.id);
    assert_eq!(signed.signer, f.receipt_key.id());
    assert!(signed.verify_signature_for_subject(&f.receipt_key, &f.subject)?);
    Ok(())
}

#[test]
fn native_receipt_refuses_wrong_role_and_withdrawn_permit() -> TestResult {
    let f = Fixture::new()?;
    let role = AuthorityRole::Capability;
    let wrong = RoleSigner::new(role, f.backend.clone());
    assert_eq!(
        NativeReceiptSigner::new(&wrong, project).err(),
        Some(ReceiptSigningError::RoleMismatch { role })
    );
    assert_eq!(f.key_reads(), 0);
    assert_eq!(f.projections(), 0);
    let signer = NativeReceiptSigner::new(&f.role, project).map_err(|e| format!("{e:?}"))?;
    let handle = ReceiptSigningHandle::from_content_preimage(OUTPUT.to_vec());
    assert_eq!(
        signer
            .sign_with_handle(f.permit(None), f.body()?, handle)
            .err(),
        Some(AdmissionMismatch)
    );
    assert_eq!(f.projections(), 1);
    assert_eq!(f.key_reads(), 0);
    assert_eq!(f.calls(), 0);
    Ok(())
}

#[test]
fn native_receipt_requires_full_verification_and_signed_host_claims() -> TestResult {
    let f = Fixture::new()?;
    let token = CapabilityToken::sign(f.token_body(), &capability_signer(&f.issuer))?;
    let basic =
        verify_capability(&token, &f.keys, &FixedClock::new(100)).map_err(|e| format!("{e:?}"))?;
    assert!(!basic.same_verified_body(&basic));
    assert!(!basic.same_verified_body(&f.verify(&token)?));
    f.refuse(f.binding(basic)?, f.body()?, AdmissionMismatch);

    // Matching host and body claims cannot override the authenticated token.
    let verified = f.verify(&token)?;
    let mut binding = f.binding(verified.clone())?;
    binding.authenticated_subject = f.issuer.public_key().id();
    let body = f.body()?;
    assert_eq!(body.subject, None);
    f.refuse(binding, body, AdmissionMismatch);

    let mut binding = f.binding(verified.clone())?;
    binding.authenticated_subject = f.issuer.public_key().id();
    let mut body = f.body()?;
    body.subject = Some(binding.authenticated_subject);
    f.refuse(binding, body, AdmissionMismatch);
    let mut binding = f.binding(verified)?;
    binding.capability_id = "other-capability".into();
    let mut body = f.body()?;
    body.capability_id = binding.capability_id.clone();
    f.refuse(binding, body, AdmissionMismatch);
    Ok(())
}

#[test]
fn native_receipt_rejects_action_and_context_substitution() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verified()?;
    let reject = |body| -> TestResult {
        f.refuse(f.binding(verified.clone())?, body, AdmissionMismatch);
        Ok(())
    };
    let mut body = f.body()?;
    body.subject = Some(f.issuer.public_key().id());
    reject(body)?;
    let mut body = f.body()?;
    body.capability_id = "other-capability".into();
    reject(body)?;
    let mut body = f.body()?;
    body.tool_name = "other".into();
    reject(body)?;
    let mut body = f.body()?;
    body.tool_server = "server-b".into();
    reject(body)?;
    let mut body = f.body()?;
    body.action.parameters = json!({"message": "changed"});
    reject(body)?;
    let mut body = f.body()?;
    body.action = ToolCallAction::from_parameters(json!({"message": "changed"}))?;
    reject(body)?;
    let mut body = f.body()?;
    body.decision = Some(Decision::Cancelled {
        reason: "cancelled".into(),
    });
    reject(body)?;
    let mut body = f.body()?;
    body.tenant_id = Some("tenant-b".into());
    reject(body)?;
    let mut body = f.body()?;
    body.policy_hash = sha256_hex(b"other-policy");
    reject(body)?;
    for (key, value) in [
        ("request_id", "request-b".into()),
        ("evaluation_id", "evaluation-b".into()),
        ("request_namespace_digest", sha256_hex(b"namespace-b")),
    ] {
        let mut body = f.body()?;
        let metadata = body.metadata.as_mut().ok_or("missing context")?;
        metadata["receipt_context"][key] = json!(value);
        reject(body)?;
    }
    // Equality alone does not establish a canonical namespace.
    let mut binding = f.binding(verified)?;
    binding.namespace = "A".repeat(64);
    let mut body = f.body()?;
    let metadata = body.metadata.as_mut().ok_or("missing context")?;
    metadata["receipt_context"]["request_namespace_digest"] = json!(binding.namespace);
    f.refuse(binding, body, AdmissionMismatch);
    Ok(())
}

#[test]
fn native_receipt_checks_attribution_and_selected_grant_bounds() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verified()?;
    // A financial grant cannot replace the native host's mandatory attribution.
    let mut body = f.body()?;
    body.metadata
        .as_mut()
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("missing metadata")?
        .remove("attribution");
    f.refuse(
        f.binding(verified.clone())?,
        body.clone(),
        AdmissionMismatch,
    );
    body.metadata.as_mut().ok_or("missing metadata")?["financial"] = json!({"grant_index": 0});
    f.refuse(
        f.binding(verified.clone())?,
        body.clone(),
        AdmissionMismatch,
    );
    body.metadata.as_mut().ok_or("missing metadata")?["financial"] =
        charged::block(f.issuer.public_key().id(), 0, 0);
    f.refuse(f.binding(verified.clone())?, body, AdmissionMismatch);

    // Inconsistent attribution, consistent but wrong tool, then out of bounds.
    for (selected, attributed) in [(0, 1), (1, 1), (2, 2)] {
        let mut binding = f.binding(verified.clone())?;
        binding.grant_index = selected;
        let mut body = f.body()?;
        let metadata = body.metadata.as_mut().ok_or("missing attribution")?;
        metadata["attribution"]["grant_index"] = json!(attributed);
        f.refuse(binding, body, AdmissionMismatch);
    }
    Ok(())
}

#[test]
fn native_receipt_refuses_durable_and_protocol_operations() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verified()?;
    let id = sha256_hex(b"operation");
    let mut body = f.body()?;
    let metadata = body.metadata.as_mut().ok_or("missing metadata")?;
    metadata["admission_operation"] = json!({"request_id": REQUEST, "operation_id": id});
    f.refuse(
        f.binding(verified.clone())?,
        body.clone(),
        AdmissionMismatch,
    );
    let mut binding = f.binding(verified.clone())?;
    binding.operation_id = Some(id);
    f.refuse(binding, body, AdmissionMismatch);
    let mut body = f.body()?;
    let metadata = body.metadata.as_mut().ok_or("missing metadata")?;
    metadata["protocol_admission"] = json!({});
    f.refuse(f.binding(verified)?, body, AdmissionMismatch);
    Ok(())
}

#[test]
fn native_receipt_refuses_rotated_signer_and_wrong_output_hash() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verified()?;
    let mut body = f.body()?;
    body.signer = f.issuer.public_key().id();
    f.refuse(
        f.binding(verified.clone())?,
        body.clone(),
        SignerKeyMismatch,
    );
    let mut binding = f.binding(verified.clone())?;
    binding.signer = body.signer;
    f.refuse(binding, body, SignerKeyMismatch);
    let projections = f.projections();
    let reads = f.key_reads();
    let mut body = f.body()?;
    let claimed = sha256_hex(b"other-output");
    body.content_hash = claimed.clone();
    f.refuse(
        f.binding(verified)?,
        body,
        ReceiptSigningError::ContentHashMismatch {
            recomputed: sha256_hex(OUTPUT),
            claimed,
        },
    );
    assert_eq!(f.projections(), projections);
    assert_eq!(f.key_reads(), reads);
    assert_eq!(f.calls(), 0);
    Ok(())
}

#[test]
fn native_receipt_binds_charges_to_the_issuer_depth_and_selected_grant() -> TestResult {
    let f = Fixture::new()?;
    let verified = f.verified()?;
    let issuer = f.issuer.public_key().id();
    let selected = || -> TestResult<NativeReceiptBinding> {
        let mut binding = f.binding(verified.clone())?;
        binding.tool_name = "other".into();
        binding.grant_index = 1;
        Ok(binding)
    };
    let mut body = f.body()?;
    body.tool_name = "other".into();
    let metadata = body.metadata.as_mut().ok_or("missing metadata")?;
    metadata["attribution"]["grant_index"] = json!(1);
    metadata["financial"] = charged::block(issuer, 1, 0);

    // Keep the native attribution and the actual invocation unchanged.
    for (holder, index, depth) in [(f.subject, 1, 0), (issuer, 1, 1), (issuer, 0, 0)] {
        let mut wrong = body.clone();
        wrong.metadata.as_mut().ok_or("missing metadata")?["financial"] =
            charged::block(holder, index, depth);
        f.refuse(selected()?, wrong, AdmissionMismatch);
    }

    let mut expected = body.clone();
    expected.subject = Some(f.subject);
    let expected = prepare_receipt_body_for_signing(expected)?;
    let signed = f.sign(selected()?, body).map_err(|e| format!("{e:?}"))?;
    assert_eq!(f.calls(), 1);
    assert_eq!(signed.id, expected.id);
    assert_eq!(signed.metadata, expected.metadata);
    assert!(signed.verify_signature_for_subject(&f.receipt_key, &f.subject)?);
    Ok(())
}
