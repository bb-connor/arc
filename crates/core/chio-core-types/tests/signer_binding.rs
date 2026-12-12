use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, KeySet, RoleSigner, Signature,
};
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_core_types::{Error, Result};

use chio_core_types::capability::{
    attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
    governance::{
        CallChainContinuationToken, CallChainContinuationTokenBody, GovernedApprovalDecision,
        GovernedApprovalToken, GovernedApprovalTokenBody, GovernedUpstreamCallChainProof,
        GovernedUpstreamCallChainProofBody, CHIO_CALL_CHAIN_CONTINUATION_SCHEMA,
    },
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::receipt::lineage::{
    ReceiptLineageEndpoints, ReceiptLineageRelationKind, ReceiptLineageStatement,
    ReceiptLineageStatementBody,
};
use chio_core_types::receipt::{
    body::{ChioReceipt, ChioReceiptBody},
    decision::{Decision, ToolCallAction},
    kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    lineage::{
        ChildRequestReceipt, ChildRequestReceiptBody, SignedExportEnvelope, SignedExportPayload,
    },
};
use chio_core_types::session::{SessionAnchor, SessionAnchorBody, SessionAnchorContext};
use chio_core_types::{
    sha256_hex, Keypair, OperationKind, OperationTerminalState, RequestId, SessionAuthContext,
    SessionId,
};

fn capability_body(issuer: KeyId, subject: KeyId) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-mismatch".to_string(),
        issuer,
        subject,
        scope: ChioScope::default(),
        issued_at: 1_710_000_000,
        expires_at: 1_710_003_600,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    }
}

fn receipt_body(signer: KeyId) -> chio_core_types::Result<ChioReceiptBody> {
    Ok(ChioReceiptBody {
        id: "receipt-mismatch".to_string(),
        timestamp: 1_710_000_000,
        capability_id: "cap-mismatch".to_string(),
        tool_server: "srv-files".to_string(),
        tool_name: "file_read".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({
            "path": "/app/src/main.rs"
        }))?,
        decision: Some(Decision::Allow),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: sha256_hex(br#"{"ok":true}"#),
        policy_hash: "policy-hash".to_string(),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer,
        subject: None,
    })
}

fn session_anchor_body(
    kernel_key: chio_core_types::PublicKey,
) -> chio_core_types::Result<SessionAnchorBody> {
    let auth = SessionAuthContext::streamable_http_static_bearer(
        "static-bearer:abcd1234",
        "cafebabe",
        Some("https://app.example".to_string()),
    );
    SessionAnchorBody::new(
        "anchor-mismatch",
        SessionAnchorContext::new(
            SessionId::new("sess-mismatch"),
            "agent-mismatch".to_string(),
            auth,
            None,
        ),
        1,
        1_710_000_000,
        kernel_key,
    )
}

fn child_request_receipt_body(kernel_key: chio_core_types::PublicKey) -> ChildRequestReceiptBody {
    ChildRequestReceiptBody {
        id: "child-receipt-mismatch".to_string(),
        timestamp: 1_710_000_000,
        session_id: SessionId::new("sess-mismatch"),
        parent_request_id: RequestId::new("parent-req-mismatch"),
        request_id: RequestId::new("child-req-mismatch"),
        operation_kind: OperationKind::ToolCall,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: sha256_hex(br#"{"child":true}"#),
        policy_hash: "policy-hash".to_string(),
        metadata: None,
        kernel_key,
    }
}

fn receipt_lineage_statement_body(
    kernel_key: chio_core_types::PublicKey,
) -> ReceiptLineageStatementBody {
    let endpoints = ReceiptLineageEndpoints::new(
        "parent-receipt-mismatch",
        "child-receipt-mismatch",
        RequestId::new("parent-req-mismatch"),
        RequestId::new("child-req-mismatch"),
        chio_core_types::session::SessionAnchorReference::new(
            "parent-anchor-mismatch",
            sha256_hex(b"parent-anchor"),
        ),
        chio_core_types::session::SessionAnchorReference::new(
            "child-anchor-mismatch",
            sha256_hex(b"child-anchor"),
        ),
    );

    ReceiptLineageStatementBody::new(
        "lineage-mismatch",
        endpoints,
        ReceiptLineageRelationKind::LocalChild,
        1_710_000_000,
        kernel_key,
    )
}

fn approval_token_body(
    approver: chio_core_types::PublicKey,
    subject: chio_core_types::PublicKey,
) -> GovernedApprovalTokenBody {
    GovernedApprovalTokenBody {
        id: "approval-mismatch".to_string(),
        approver,
        subject,
        governed_intent_hash: sha256_hex(b"governed-intent"),
        request_id: "req-mismatch".to_string(),
        threshold_proposal_hash: None,
        issued_at: 1_710_000_000,
        expires_at: 1_710_003_600,
        decision: GovernedApprovalDecision::Approved,
    }
}

fn upstream_call_chain_proof_body(
    signer: chio_core_types::PublicKey,
    subject: chio_core_types::PublicKey,
) -> GovernedUpstreamCallChainProofBody {
    GovernedUpstreamCallChainProofBody {
        signer,
        subject,
        chain_id: "chain-mismatch".to_string(),
        parent_request_id: "parent-req-mismatch".to_string(),
        parent_receipt_id: Some("parent-receipt-mismatch".to_string()),
        origin_subject: "origin-subject".to_string(),
        delegator_subject: "delegator-subject".to_string(),
        issued_at: 1_710_000_000,
        expires_at: 1_710_003_600,
    }
}

fn continuation_token_body(
    signer: chio_core_types::PublicKey,
    subject: chio_core_types::PublicKey,
) -> CallChainContinuationTokenBody {
    CallChainContinuationTokenBody {
        schema: CHIO_CALL_CHAIN_CONTINUATION_SCHEMA.to_string(),
        token_id: "continuation-mismatch".to_string(),
        signer,
        subject,
        chain_id: "chain-mismatch".to_string(),
        parent_request_id: "parent-req-mismatch".to_string(),
        parent_receipt_id: Some("parent-receipt-mismatch".to_string()),
        parent_receipt_hash: Some(sha256_hex(b"parent-receipt")),
        parent_session_anchor: None,
        current_subject: "current-subject".to_string(),
        delegator_subject: "delegator-subject".to_string(),
        origin_subject: "origin-subject".to_string(),
        parent_capability_id: Some("cap-parent".to_string()),
        delegation_link_hash: Some(sha256_hex(b"delegation-link")),
        governed_intent_hash: Some(sha256_hex(b"governed-intent")),
        audience: None,
        nonce: Some("nonce-mismatch".to_string()),
        issued_at: 1_710_000_000,
        expires_at: 1_710_003_600,
    }
}

fn assert_signer_mismatch<T>(result: chio_core_types::Result<T>, artifact: &str, field: &str) {
    match result {
        Err(chio_core_types::Error::InvalidPublicKey(message)) => {
            assert_eq!(
                message,
                format!("{artifact} {field} does not match signing key")
            );
        }
        Err(other) => panic!("expected signer mismatch for {artifact} {field}, got {other:?}"),
        Ok(_) => panic!("expected signer mismatch for {artifact} {field}, signing succeeded"),
    }
}

fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, std::sync::Arc::new(Keypair::from_seed(&[seed; 32])))
}

#[test]
fn capability_sign_rejects_embedded_issuer_mismatch() -> chio_core_types::Result<()> {
    let pinned = Keypair::from_seed(&[41; 32]).public_key();
    let wrong = Keypair::from_seed(&[42; 32]).public_key();
    let subject = Keypair::generate().public_key().id();
    let body = || capability_body(pinned.id(), subject);

    assert!(matches!(
        CapabilityToken::sign(body(), &role_signer(AuthorityRole::Capability, 42)),
        Err(Error::SignerKeyMismatch)
    ));
    let token = CapabilityToken::sign(body(), &role_signer(AuthorityRole::Capability, 41))?;
    assert!(token.verify_signature(&pinned)?);
    assert!(matches!(
        token.verify_signature(&wrong),
        Err(Error::SignerKeyMismatch)
    ));
    Ok(())
}

#[test]
fn delegated_artifact_signers_reject_embedded_key_mismatches() -> chio_core_types::Result<()> {
    let embedded_signer = Keypair::generate();
    let actual_signer = Keypair::generate();
    let subject = Keypair::generate();

    assert_signer_mismatch(
        GovernedUpstreamCallChainProof::sign(
            upstream_call_chain_proof_body(embedded_signer.public_key(), subject.public_key()),
            &actual_signer,
        ),
        "call-chain proof",
        "signer",
    );
    GovernedUpstreamCallChainProof::sign(
        upstream_call_chain_proof_body(embedded_signer.public_key(), subject.public_key()),
        &embedded_signer,
    )?;

    assert_signer_mismatch(
        CallChainContinuationToken::sign(
            continuation_token_body(embedded_signer.public_key(), subject.public_key()),
            &actual_signer,
        ),
        "continuation token",
        "signer",
    );
    CallChainContinuationToken::sign(
        continuation_token_body(embedded_signer.public_key(), subject.public_key()),
        &embedded_signer,
    )?;
    Ok(())
}

#[test]
fn approval_signers_reject_embedded_approver_mismatches() -> chio_core_types::Result<()> {
    let embedded_approver = Keypair::generate();
    let actual_signer = Keypair::generate();
    let subject = Keypair::generate();

    assert_signer_mismatch(
        GovernedApprovalToken::sign(
            approval_token_body(embedded_approver.public_key(), subject.public_key()),
            &actual_signer,
        ),
        "governed approval token",
        "approver",
    );
    GovernedApprovalToken::sign(
        approval_token_body(embedded_approver.public_key(), subject.public_key()),
        &embedded_approver,
    )?;
    Ok(())
}

#[test]
fn delegation_link_sign_rejects_embedded_delegator_mismatch() -> chio_core_types::Result<()> {
    let pinned = Keypair::from_seed(&[43; 32]).public_key();
    let wrong = Keypair::from_seed(&[44; 32]).public_key();
    let delegatee = Keypair::generate().public_key().id();
    let parent_hash = scope_hash(&ChioScope::default())?;
    let body = || DelegationLinkBody {
        capability_id: "cap-parent".to_string(),
        delegator: pinned.id(),
        delegatee,
        attenuations: Vec::new(),
        timestamp: 1_710_000_000,
        scope_hash: parent_hash.clone(),
        aggregate_budget: None,
        cumulative_approval: None,
    };

    assert!(matches!(
        DelegationLink::sign(body(), &role_signer(AuthorityRole::Subject, 44)),
        Err(Error::SignerKeyMismatch)
    ));
    let link = DelegationLink::sign(body(), &role_signer(AuthorityRole::Subject, 43))?;
    assert!(link.verify_signature(&pinned)?);
    assert!(matches!(
        link.verify_signature(&wrong),
        Err(Error::SignerKeyMismatch)
    ));
    Ok(())
}

#[test]
fn receipt_sign_rejects_embedded_signer_mismatch() -> chio_core_types::Result<()> {
    let pinned = Keypair::from_seed(&[45; 32]).public_key();
    let wrong = Keypair::from_seed(&[46; 32]).public_key();

    assert!(matches!(
        ChioReceipt::sign(
            receipt_body(pinned.id())?,
            &role_signer(AuthorityRole::Receipt, 46)
        ),
        Err(Error::SignerKeyMismatch)
    ));
    let receipt = ChioReceipt::sign(
        receipt_body(pinned.id())?,
        &role_signer(AuthorityRole::Receipt, 45),
    )?;
    assert!(receipt.verify_signature(&pinned)?);
    assert!(matches!(
        receipt.verify_signature(&wrong),
        Err(Error::SignerKeyMismatch)
    ));
    Ok(())
}

#[test]
fn child_receipt_signers_reject_embedded_kernel_key_mismatches() -> chio_core_types::Result<()> {
    let embedded_kernel = Keypair::generate();
    let actual_signer = Keypair::generate();

    assert_signer_mismatch(
        ChildRequestReceipt::sign(
            child_request_receipt_body(embedded_kernel.public_key()),
            &actual_signer,
        ),
        "child request receipt",
        "kernel_key",
    );
    ChildRequestReceipt::sign(
        child_request_receipt_body(embedded_kernel.public_key()),
        &embedded_kernel,
    )?;
    Ok(())
}

#[test]
fn receipt_lineage_sign_rejects_embedded_kernel_key_mismatch() -> chio_core_types::Result<()> {
    let embedded_kernel = Keypair::generate();
    let actual_signer = Keypair::generate();

    assert_signer_mismatch(
        ReceiptLineageStatement::sign(
            receipt_lineage_statement_body(embedded_kernel.public_key()),
            &actual_signer,
        ),
        "receipt lineage statement",
        "kernel_key",
    );
    ReceiptLineageStatement::sign(
        receipt_lineage_statement_body(embedded_kernel.public_key()),
        &embedded_kernel,
    )?;
    Ok(())
}

#[test]
fn session_anchor_sign_rejects_embedded_kernel_key_mismatch() -> chio_core_types::Result<()> {
    let embedded_kernel = Keypair::generate();
    let actual_signer = Keypair::generate();

    assert_signer_mismatch(
        SessionAnchor::sign(
            session_anchor_body(embedded_kernel.public_key())?,
            &actual_signer,
        ),
        "session anchor",
        "kernel_key",
    );
    SessionAnchor::sign(
        session_anchor_body(embedded_kernel.public_key())?,
        &embedded_kernel,
    )?;
    Ok(())
}

fn export_signer(seed: u8) -> RoleSigner {
    role_signer(AuthorityRole::Receipt, seed)
}

#[test]
fn body_ref_is_equal_for_two_signings_of_one_body_by_one_key() -> Result<()> {
    let signer = export_signer(88);
    let public = Keypair::from_seed(&[88; 32]).public_key();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, public.clone())])?;
    let body = ExportFixture { value: 9 };
    let first = SignedExportEnvelope::sign(body.clone(), &signer)?;
    let second = SignedExportEnvelope::sign(body, &signer)?;
    let reference = first.body_ref()?;
    for envelope in [first, second] {
        assert_eq!(envelope.signer, public.id());
        assert_eq!(envelope.body_ref()?, reference);
        assert_eq!(envelope.verify(&keys)?.body_ref(), reference);
    }
    Ok(())
}

#[test]
fn body_ref_differs_when_the_same_body_is_signed_by_another_key() -> Result<()> {
    let body = ExportFixture { value: 9 };
    let first = SignedExportEnvelope::sign(body.clone(), &export_signer(88))?;
    let second = SignedExportEnvelope::sign(body, &export_signer(89))?;
    assert_ne!(first.body_ref()?, second.body_ref()?);
    Ok(())
}

#[test]
fn no_identifier_depends_on_signature_bytes() -> Result<()> {
    let mut envelope = SignedExportEnvelope::sign(ExportFixture { value: 9 }, &export_signer(88))?;
    let reference = envelope.body_ref()?;
    let mut bytes = *envelope.signature.as_bytes();
    bytes[0] ^= 1;
    envelope.signature = Signature::from_bytes(&bytes)?;
    assert_eq!(envelope.body_ref()?, reference);
    envelope.body.value += 1;
    assert_ne!(envelope.body_ref()?, reference);
    Ok(())
}

#[test]
fn body_ref_binds_schema_raw_key_id_and_canonical_body() -> Result<()> {
    use sha2::{Digest, Sha256};
    let envelope = SignedExportEnvelope::sign(ExportFixture { value: 9 }, &export_signer(88))?;
    let expected = Sha256::new()
        .chain_update(b"chio.signed-body-ref.v1\0")
        .chain_update(Sha256::digest(ExportFixture::SCHEMA_ID.as_bytes()))
        .chain_update(envelope.signer.as_bytes())
        .chain_update(Sha256::digest(br#"{"value":9}"#))
        .finalize();
    let reference = envelope.body_ref()?;
    assert_eq!(serde_json::to_value(reference)?, hex::encode(expected));
    assert_eq!(
        serde_json::from_value::<SignedBodyRef>(serde_json::to_value(reference)?)?,
        reference
    );
    for invalid in [
        "A".repeat(64),
        "a".repeat(63),
        "g".repeat(64),
        format!("0x{reference}"),
    ] {
        assert!(serde_json::from_value::<SignedBodyRef>(invalid.into()).is_err());
    }
    Ok(())
}

#[test]
fn verify_as_requires_the_expected_party_and_side_key() -> Result<()> {
    let body = ExportFixture { value: 9 };
    let envelope = SignedExportEnvelope::sign(body.clone(), &export_signer(88))?;
    let public = Keypair::from_seed(&[88; 32]).public_key();
    let expected = public.id();
    let other = Keypair::from_seed(&[89; 32]).public_key();
    let side = KeySet::from_untrusted_keys([public, other.clone()])?;
    assert!(matches!(
        envelope.clone().verify_as(&other.id(), &side),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        envelope.clone().verify_as(&expected, &KeySet::default()),
        Err(Error::UnresolvedSigner {
            role: AuthorityRole::Receipt
        })
    ));
    let mut tampered = envelope.clone();
    tampered.body.value += 1;
    assert!(matches!(
        tampered.verify_as(&expected, &side),
        Err(Error::SignatureRejected)
    ));
    assert_eq!(envelope.verify_as(&expected, &side)?.into_body(), body);
    Ok(())
}

#[test]
fn side_key_that_hashes_to_another_id_is_refused() {
    let claimed = Keypair::from_seed(&[88; 32]).public_key().id();
    let other = Keypair::from_seed(&[89; 32]).public_key();
    assert!(matches!(
        KeySet::from_untrusted_entries([(claimed, other)]),
        Err(Error::InvalidKeyId(_))
    ));
}

#[test]
fn duplicate_side_key_id_is_refused() {
    let key = Keypair::from_seed(&[88; 32]).public_key();
    assert!(matches!(
        KeySet::from_untrusted_keys([key.clone(), key]),
        Err(Error::InvalidKeyId(_))
    ));
}

#[test]
fn export_envelope_refuses_a_signer_outside_the_schema_role() {
    let signer = RoleSigner::new(
        AuthorityRole::Subject,
        std::sync::Arc::new(Keypair::from_seed(&[88; 32])),
    );
    assert!(matches!(
        SignedExportEnvelope::sign(ExportFixture { value: 9 }, &signer),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Subject
        })
    ));
}

#[test]
fn export_envelope_refuses_an_unregistered_payload_id() {
    assert!(matches!(
        SignedExportEnvelope::sign(UnregisteredExportFixture { value: 9 }, &export_signer(88)),
        Err(chio_core_types::Error::UnregisteredSchemaId(ref id)) if id == "chio.unregistered-export-fixture.v1"
    ));
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct ExportFixture {
    value: u32,
}

impl SignedExportPayload for ExportFixture {
    const SCHEMA_ID: &'static str =
        chio_core_types::receipt::evidence::EVIDENCE_EXPORT_COMMITMENT_SCHEMA;
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
struct UnregisteredExportFixture {
    value: u32,
}

impl SignedExportPayload for UnregisteredExportFixture {
    const SCHEMA_ID: &'static str = "chio.unregistered-export-fixture.v1";
}
