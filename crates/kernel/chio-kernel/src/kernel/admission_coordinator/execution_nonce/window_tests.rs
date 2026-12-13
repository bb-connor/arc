//! Signed, operation-bound nonce and cumulative challenge. These checks
//! run before any store lease, participant release, or dispatch.
use super::{require_issuance_digest, require_live_nonce, require_nonce_window, RETAINED_EXPIRED};
use crate::admission_operation::{
    immutable_tool_request_hash, AdmissionAuthorityProfileV1, AdmissionDigest,
    AdmissionExecutionNonceReservationV1, AdmissionIdentifier, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationKind, AdmissionOperationV1,
    AdmissionParticipantRequirements, AdmissionRequestBindingV1, AuthenticatedRequestNamespace,
    RetainedToolAdmissionRequestV1, SideEffectClass,
};
use crate::approval::ToolApprovalContext;
use crate::execution_nonce::{ExecutionNonceConfig, ExecutionNonceError};
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::request_matching::resolve_required_matching_grants;
use crate::runtime::ToolCallRequest;
use crate::threshold_approval::authorization_capability_hash;
use crate::tool_outcome::FrozenReceiptSigningIdentityV1;
use crate::KernelError;
use chio_core_types::capability::governance::{
    GovernedTransactionIntent, GovernedTransactionIntentBody, ThresholdApprovalProposal,
    ThresholdApprovalProposalBody, THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
};
use chio_core_types::capability::scope::{
    ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant,
};
use chio_core_types::capability::threshold_approval::{
    ThresholdApprovalRequirement, ThresholdApproverIdentity,
};
use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
use chio_core_types::crypto::{canonical_json_bytes, AuthorityRole, KeyId, Keypair, RoleSigner};
use chio_core_types::sha256_hex;
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TENANT: &str = "route-tenant";
const REQUEST: &str = "approve-bounded-transfer";
const CREATED: u64 = 110;
const EXPIRES: u64 = 240;

fn key(seed: u8) -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[seed; 32]))
}

fn request(policy: &str, subject: KeyId) -> TestResult<ToolCallRequest> {
    let amount = MonetaryAmount {
        units: 100,
        currency: "USD".into(),
    };
    let constraint = Constraint::RequireCumulativeApprovalAbove {
        threshold: amount.clone(),
        approval_budget_id: "route-budget".into(),
        approval_budget_epoch: 1,
        cumulative_approval_root_binding: None,
    };
    let issuer = key(11);
    let issuer_key = issuer.public_key();
    let signer = RoleSigner::new(AuthorityRole::Capability, issuer);
    let body = CapabilityTokenBody {
        id: "route-capability".into(),
        issuer: issuer_key.id(),
        subject,
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "ledger".into(),
                tool_name: "transfer".into(),
                operations: vec![Operation::Invoke],
                constraints: vec![constraint],
                max_invocations: Some(1),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: 100,
        expires_at: EXPIRES,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let capability = CapabilityToken::sign(body, &signer)?;
    assert!(capability.verify_signature_at(&issuer_key, CREATED)?);
    let arguments = serde_json::json!({"amount": 100, "currency": "USD"});
    let mut intent = GovernedTransactionIntent {
        id: "route-intent".into(),
        server_id: "ledger".into(),
        tool_name: "transfer".into(),
        purpose: "authorize one bounded transfer".into(),
        max_amount: Some(amount),
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: GovernedTransactionIntentBody::ToolInvocation,
    };
    ToolApprovalContext::bind(
        &mut intent,
        &capability,
        &arguments,
        REQUEST,
        policy,
        TENANT,
    )?;
    Ok(ToolCallRequest {
        request_id: REQUEST.into(),
        capability,
        server_id: intent.server_id.clone(),
        tool_name: intent.tool_name.clone(),
        agent_id: subject.to_hex(),
        arguments,
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    })
}

fn fixture() -> TestResult<(
    AdmissionExecutionNonceReservationV1,
    AdmissionExecutionNonceReservationV1,
    ThresholdApprovalProposal,
)> {
    let policy = sha256_hex(b"nonce-window-policy");
    let request = request(&policy, key(12).public_key().id())?;
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, key(14)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, key(16)),
            capability: RoleSigner::new(AuthorityRole::Capability, key(11)),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    let snapshot =
        KernelAuthoritySnapshot::new(Arc::new(slots), &Default::default(), &Default::default())?;
    let request = &request;
    let grants = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let profile = AdmissionAuthorityProfileV1::unconfigured_for_test()?;
    let receipt = FrozenReceiptSigningIdentityV1::new(key(14).public_key());
    let original = RetainedToolAdmissionRequestV1::from_admission(
        request,
        &grants,
        &[],
        None,
        &profile,
        &receipt,
        None,
    )?;
    let immutable =
        immutable_tool_request_hash(request, &grants, &[], None, &profile, &receipt, None)?;
    let binding = AdmissionOperationBindingV1::new(AdmissionOperationBindingInputV1 {
        kind: AdmissionOperationKind::ToolDispatch,
        namespace: AuthenticatedRequestNamespace::from_authentication_context(
            AdmissionIdentifier::try_new("authority", "route-coordinator")?,
            TENANT,
        )?,
        request_id: AdmissionIdentifier::try_new("request_id", REQUEST)?,
        capability_id: AdmissionIdentifier::try_new("capability_id", &request.capability.id)?,
        authorization_capability_hash: AdmissionDigest::try_new(
            "capability",
            authorization_capability_hash(&request.capability)?,
        )?,
        request_binding: AdmissionRequestBindingV1::new_with_action_parameter_hash(
            immutable,
            AdmissionDigest::try_new(
                "action",
                sha256_hex(&canonical_json_bytes(&request.arguments)?),
            )?,
            AdmissionParticipantRequirements {
                broker_attempt: true,
                budget_capture: true,
                approval: true,
                execution_nonce: true,
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy", policy.clone())?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    let operation = AdmissionOperationV1::prepare(binding, 1)?;
    let mint = || {
        AdmissionExecutionNonceReservationV1::mint_for_operation(
            &operation,
            &original,
            &snapshot,
            &ExecutionNonceConfig {
                nonce_ttl_secs: 10,
                ..Default::default()
            },
            111_000,
        )
    };
    let reviewer = key(13).public_key();
    let pin = key(11).public_key().id();
    let subject_id = request.capability.subject;
    let intent = request
        .governed_intent
        .as_ref()
        .ok_or("missing test intent")?;
    let intent_hash = intent.binding_hash()?;
    let requirement = ThresholdApprovalRequirement::new(
        policy,
        1,
        vec![ThresholdApproverIdentity {
            identifier: "reviewer".into(),
            public_key: reviewer,
        }],
        "directory-1".into(),
        60,
    )?;
    let body = ThresholdApprovalProposalBody {
        schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
        proposal_id: operation.binding().operation_id().as_str().into(),
        request_id: REQUEST.into(),
        governed_intent_hash: intent_hash,
        subject: subject_id,
        authorizing_capability_digest: authorization_capability_hash(&request.capability)?,
        policy_hash: requirement.policy_hash.clone(),
        threshold: requirement.threshold,
        eligible_set_digest: requirement.eligible_set_digest.clone(),
        proposal_created_at: CREATED,
        proposal_deadline: ThresholdApprovalProposalBody::proposal_deadline(
            CREATED,
            requirement.timeout_seconds,
            request.capability.expires_at,
            intent.governed_operation_expires_at(),
        )?,
        policy_authority: pin,
    };
    let proposal = ThresholdApprovalProposal::sign(body, snapshot.authorities().capability())?;
    assert!(proposal.verify_signature(&pin, &snapshot)?);
    Ok((mint()?, mint()?, proposal))
}

#[test]
fn operation_nonce_window_is_inclusive_at_issue_and_exclusive_at_expiry() -> TestResult {
    let (issued, _, proposal) = fixture()?;
    let nonce = issued.signed_nonce();
    assert_eq!(nonce.nonce.issued_at, 111);
    assert_eq!(nonce.expires_at(), 121);
    let parked_at = proposal
        .body()
        .proposal_created_at
        .checked_mul(1000)
        .ok_or("time overflow")?;
    for before in [parked_at, 110_999] {
        assert!(matches!(
            require_live_nonce(nonce, before),
            Err(KernelError::ExecutionNonce(
                ExecutionNonceError::NotYetValid
            ))
        ));
        assert!(matches!(
            require_nonce_window(nonce, before, RETAINED_EXPIRED),
            Err(KernelError::ExecutionNonce(
                ExecutionNonceError::NotYetValid
            ))
        ));
    }
    for live in [111_000, 120_999] {
        require_live_nonce(nonce, live)?;
        require_nonce_window(nonce, live, RETAINED_EXPIRED)?;
    }
    assert!(matches!(
        require_live_nonce(nonce, 121_000),
        Err(KernelError::DurableAdmission(detail)) if detail == "execution nonce expired"
    ));
    assert!(matches!(
        require_nonce_window(nonce, 121_000, RETAINED_EXPIRED),
        Err(KernelError::DurableAdmission(detail))
            if detail == "retained execution nonce expired; retry with a fresh request"
    ));
    Ok(())
}

#[test]
fn same_operation_and_dispatch_key_cannot_substitute_a_second_issuance() -> TestResult {
    let (issued, other, _) = fixture()?;
    let digest = AdmissionDigest::try_new(
        "execution_nonce_issuance_digest",
        sha256_hex(issued.canonical_bytes()),
    )?;
    assert_ne!(issued.nonce_id(), other.nonce_id());
    for candidate in [None, Some(&digest)] {
        assert!(matches!(
            require_issuance_digest(candidate, &other),
            Err(KernelError::DurableAdmission(detail))
                if detail == "execution nonce differs from its original issuance digest"
        ));
    }
    require_issuance_digest(Some(&digest), &issued)?;
    Ok(())
}
