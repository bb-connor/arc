use super::*;
use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::capability::{
    attenuation::scope_hash,
    features::CapabilityNegotiation,
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet, Keypair, RoleSigner};
use chio_kernel_core::{verify_capability, verify_capability_full, FixedClock, NoopBudgetRegistry};
use std::{collections::BTreeMap, sync::Arc};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    snapshot: KernelAuthoritySnapshot,
    request: ToolCallRequest,
    verified: VerifiedCapability,
}

fn fixture(issuer_seed: u8) -> TestResult<Fixture> {
    fixture_with_subject(issuer_seed, 63)
}

fn fixture_with_subject(issuer_seed: u8, subject_seed: u8) -> TestResult<Fixture> {
    let signer = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    let issuer = Keypair::from_seed(&[issuer_seed; 32]).public_key().id();
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "records".into(),
            tool_name: "read".into(),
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
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, 61),
            dispatch: signer(AuthorityRole::Dispatch, 62),
            capability: signer(AuthorityRole::Capability, issuer_seed),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let snapshot = KernelAuthoritySnapshot::new_with_roots(
        Arc::new(slots),
        &BTreeMap::new(),
        &KeySet::default(),
        &[(issuer, root)].into(),
    )?;
    let subject = Keypair::from_seed(&[subject_seed; 32]).public_key().id();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "bound-response".into(),
            issuer,
            subject,
            scope,
            issued_at: 80,
            expires_at: 120,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &signer(AuthorityRole::Capability, issuer_seed),
    )?;
    let verified = verify_capability_full(
        &token,
        &snapshot,
        &FixedClock::new(100),
        &CapabilityNegotiation::v1_default(),
        &|id: &KeyId| snapshot.trusted_scope_hash(id),
        &mut NoopBudgetRegistry,
    )
    .map_err(|e| format!("{e:?}"))?;
    let request = ToolCallRequest {
        request_id: "decision".into(),
        capability: token,
        tool_name: "read".into(),
        server_id: "records".into(),
        agent_id: subject.to_hex(),
        arguments: serde_json::json!({}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: vec![],
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    Ok(Fixture {
        snapshot,
        request,
        verified,
    })
}

#[test]
fn unverified_refusal_cannot_claim_a_subject_or_authorize_an_allow() -> TestResult {
    let fixture = fixture(64)?;
    let authority = ResponseAuthority::unverified(&fixture.snapshot, ReceiptTenant::LocalSystem);
    assert!(std::ptr::eq(authority.snapshot(), &fixture.snapshot));
    assert!(authority.verified(&fixture.request)?.is_none());
    assert!(authority.require_verified(&fixture.request).is_err());
    Ok(())
}

#[test]
fn receipt_selection_rejects_a_different_issuer_or_only_local_verification() -> TestResult {
    let fixture = fixture(64)?;
    let other = self::fixture(65)?;
    let request = &fixture.request;
    let local = verify_capability(
        &request.capability,
        &fixture.snapshot,
        &FixedClock::new(100),
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(ResponseAuthority::authenticated(
        &fixture.snapshot,
        ReceiptTenant::LocalSystem,
        &local
    )
    .verified(request)
    .is_err());
    assert!(ResponseAuthority::authenticated(
        &other.snapshot,
        ReceiptTenant::LocalSystem,
        &fixture.verified
    )
    .verified(request)
    .is_err());
    Ok(())
}

#[test]
fn a_changed_token_cannot_be_downgraded_to_an_unverified_refusal() -> TestResult {
    let fixture = fixture(64)?;
    let authority = ResponseAuthority::authenticated(
        &fixture.snapshot,
        ReceiptTenant::LocalSystem,
        &fixture.verified,
    );
    assert!(std::ptr::eq(
        authority.require_verified(&fixture.request)?,
        &fixture.verified
    ));
    let mut request = fixture.request;
    let original = request.capability.clone();
    request.capability.expires_at += 1;
    assert!(authority.verified(&request).is_err());
    request.capability = original.clone();
    request.capability.signature = self::fixture(65)?.request.capability.signature;
    assert!(fixture
        .verified
        .matches_verified_token_body(&request.capability));
    assert!(authority.verified(&request).is_err());
    Ok(())
}

#[test]
fn another_valid_subject_with_the_same_capability_id_cannot_replace_the_original() -> TestResult {
    let original = fixture(64)?;
    let other = fixture_with_subject(64, 66)?;
    assert_eq!(original.verified.id(), other.verified.id());
    assert_eq!(original.verified.issuer(), other.verified.issuer());
    assert_ne!(original.verified.subject(), other.verified.subject());
    let selected = ResponseAuthority::authenticated(
        &original.snapshot,
        ReceiptTenant::LocalSystem,
        &original.verified,
    );
    assert!(selected.require_verified(&other.request).is_err());
    let reissued = fixture(64)?;
    assert!(selected.require_verified(&reissued.request).is_ok());
    Ok(())
}

fn signed_decision(
    request: &ToolCallRequest,
    seed: u8,
    subject: Option<KeyId>,
    decision: chio_core_types::receipt::decision::Decision,
) -> TestResult<chio_core_types::receipt::body::ChioReceipt> {
    use chio_core_types::receipt::{
        body::{ChioReceipt, ChioReceiptBody},
        decision::ToolCallAction,
    };

    let key = Keypair::from_seed(&[seed; 32]);
    let body = ChioReceiptBody {
        id: "draft".into(),
        timestamp: 100,
        capability_id: request.capability.id.clone(),
        tool_server: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        action: ToolCallAction::from_parameters(request.arguments.clone())?,
        decision: Some(decision),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: chio_core_types::sha256_hex(b"null"),
        policy_hash: chio_core_types::sha256_hex(b"policy"),
        evidence: Vec::new(),
        metadata: Some(serde_json::json!({"receipt_context":{"request_id":request.request_id}})),
        trust_level: Default::default(),
        tenant_id: None,
        signer: key.public_key().id(),
        subject,
    };
    Ok(ChioReceipt::sign(
        body,
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)),
    )?)
}

#[test]
fn publication_requires_the_original_request_and_receipt_slot() -> TestResult {
    use chio_core_types::receipt::decision::Decision;
    let mut original = fixture(64)?;
    let authority = ResponseAuthority::authenticated(
        &original.snapshot,
        ReceiptTenant::LocalSystem,
        &original.verified,
    );
    let subject = Some(original.verified.subject());
    let receipt = signed_decision(&original.request, 61, subject, Decision::Allow)?;
    let other = signed_decision(&original.request, 67, subject, Decision::Allow)?;
    let other_subject = signed_decision(
        &original.request,
        61,
        Some(original.verified.issuer()),
        Decision::Allow,
    )?;
    authority.require_receipt(&original.request, &receipt)?;
    assert!(authority
        .require_receipt(&original.request, &other)
        .is_err());
    assert!(authority
        .require_receipt(&original.request, &other_subject)
        .is_err());
    original.request.request_id.push('x');
    assert!(authority
        .require_receipt(&original.request, &receipt)
        .is_err());
    original.request.request_id.pop();
    original.request.arguments = serde_json::json!({"other":true});
    assert!(authority
        .require_receipt(&original.request, &receipt)
        .is_err());
    Ok(())
}

#[test]
fn only_a_subjectless_refusal_can_precede_verification() -> TestResult {
    use chio_core_types::receipt::decision::Decision;
    let original = fixture(64)?;
    let authority = ResponseAuthority::unverified(&original.snapshot, ReceiptTenant::LocalSystem);
    let request = &original.request;
    let deny = || Decision::Deny {
        reason: "initial admission refused".into(),
        guard: "issuer".into(),
    };
    let omitted = signed_decision(request, 61, None, deny())?;
    let attributed = signed_decision(request, 61, Some(original.verified.subject()), deny())?;
    let allow = signed_decision(request, 61, None, Decision::Allow)?;
    authority.require_receipt(request, &omitted)?;
    assert!(authority.require_receipt(request, &attributed).is_err());
    assert!(authority.require_receipt(request, &allow).is_err());
    assert!(ResponseAuthority::authenticated(
        &original.snapshot,
        ReceiptTenant::LocalSystem,
        &original.verified
    )
    .require_receipt(request, &omitted)
    .is_err());
    Ok(())
}
