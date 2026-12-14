//! Signed input controls for the caller retry boundary. No live execution or store.
use super::{
    check_caller_presentation, match_caller_security, CallerStartCredentials,
    SecurityInvocationContext,
};
use crate::admission_operation::{
    immutable_tool_request_hash, AdmissionAuthorityProfileV1,
    AdmissionAuthorityUse::Fresh,
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationKind, AdmissionParticipantRequirements,
    AdmissionRequestBindingV1, AuthenticatedRequestNamespace, OriginalThresholdAuthority,
    OriginalThresholdRoute,
    OriginalThresholdRoute::{CumulativeParked, Direct},
    SideEffectClass,
};
use crate::approval::ToolApprovalContext;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::kernel::key_resolver::KernelKeyResolver;
use crate::kernel::SecurityInvocationContextV1;
use crate::receipt_store::ThresholdApprovalReplayReservationV1;
use crate::request_matching::resolve_required_matching_grants;
use crate::runtime::ToolCallRequest;
use crate::threshold_approval::authorization_capability_hash;
use crate::FrozenSignerIdentityV1;
use chio_core_types::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
};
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

fn request(
    route: OriginalThresholdRoute,
    policy: &str,
    subject: KeyId,
) -> TestResult<ToolCallRequest> {
    let amount = MonetaryAmount {
        units: 100,
        currency: "USD".into(),
    };
    let constraint = match route {
        Direct => Constraint::RequireApprovalAbove {
            threshold_units: 100,
        },
        CumulativeParked => Constraint::RequireCumulativeApprovalAbove {
            threshold: amount.clone(),
            approval_budget_id: "route-budget".into(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: None,
        },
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
    // Neither original grant authorizes delegation.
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

fn operation(
    request: &ToolCallRequest,
    policy: &str,
    receipt: &FrozenSignerIdentityV1,
) -> TestResult<AdmissionOperationBindingV1> {
    let grants = resolve_required_matching_grants(
        &request.capability,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
        None,
    )?;
    let immutable = immutable_tool_request_hash(
        request,
        &grants,
        &[],
        None,
        &AdmissionAuthorityProfileV1::unconfigured_for_test()?,
        receipt,
        None,
    )?;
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
                ..AdmissionParticipantRequirements::NONE
            },
        )?,
        policy_hash: AdmissionDigest::try_new("policy", policy)?,
        effect_class: SideEffectClass::SideEffecting,
    })?;
    binding.validate()?;
    Ok(binding)
}

fn vote(
    proposal: &ThresholdApprovalProposal,
    id: &str,
    issued_at: u64,
    expires_at: u64,
) -> TestResult<GovernedApprovalToken> {
    let reviewer = key(13);
    let body = GovernedApprovalTokenBody {
        id: id.into(),
        approver: reviewer.public_key().id(),
        subject: key(12).public_key().id(),
        governed_intent_hash: proposal.body().governed_intent_hash.clone(),
        request_id: REQUEST.into(),
        threshold_proposal_hash: Some(proposal.proposal_hash()?),
        issued_at,
        expires_at,
        decision: GovernedApprovalDecision::Approved,
    };
    Ok(GovernedApprovalToken::sign(
        body,
        &RoleSigner::new(AuthorityRole::Subject, reviewer),
    )?)
}

#[test]
fn replay_requires_the_original_signed_set_or_no_presentation() -> TestResult {
    for route in [Direct, CumulativeParked] {
        let subject = key(12).public_key();
        let reviewer = key(13).public_key();
        let receipt = key(14).public_key();
        let policy_key = key(15);
        let pin = policy_key.public_key().id();
        let keys = Arc::new(KernelKeyResolver::pinned([
            (AuthorityRole::Capability, policy_key.public_key()),
            (AuthorityRole::Capability, key(11).public_key()),
            (AuthorityRole::Subject, subject.clone()),
            (AuthorityRole::Subject, reviewer.clone()),
            (AuthorityRole::Receipt, receipt.clone()),
        ])?);
        let signer = RoleSigner::new(AuthorityRole::Capability, policy_key);
        let requirement = ThresholdApprovalRequirement::new(
            sha256_hex(br#"{"server":"ledger","threshold":1,"tool":"transfer"}"#),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "reviewer".into(),
                public_key: reviewer,
            }],
            "directory-1".into(),
            60,
        )?;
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
        let snapshot = KernelAuthoritySnapshot::new(
            Arc::new(slots),
            &Default::default(),
            &Default::default(),
        )?;
        let frozen = snapshot.authorities().freeze(AuthorityRole::Receipt)?;
        if frozen.key_id() != receipt.id() {
            return Err("fixture Receipt slot differs from the pinned key".into());
        }
        let request = request(route, requirement.policy_hash(), subject.id())?;
        let binding = operation(&request, requirement.policy_hash(), &frozen)?;
        let intent = request
            .governed_intent
            .as_ref()
            .ok_or("missing original intent")?;
        let intent_hash = intent.binding_hash()?;
        let subject_id = subject.id();
        let body = ThresholdApprovalProposalBody {
            schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
            proposal_id: binding.operation_id().as_str().into(),
            request_id: REQUEST.into(),
            governed_intent_hash: intent_hash.clone(),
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
        let proposal = ThresholdApprovalProposal::sign(body, &signer)?;

        let signed = vote(&proposal, "original", CREATED, CREATED + 30)?;
        let set = ThresholdApprovalReplayReservationV1::from_evidence(
            proposal.clone(),
            vec![signed.clone()],
            &requirement,
            &pin,
            keys.as_ref(),
        )?;
        let authority = OriginalThresholdAuthority::new(
            &binding,
            Fresh,
            route,
            &proposal,
            &requirement,
            &pin,
            keys,
        )?
        .with_retained_set(set)?;
        let check = |input: &CallerStartCredentials, at| {
            check_caller_presentation(
                input,
                Some(&authority),
                &binding,
                &request,
                Some(&requirement),
                at,
            )
        };
        let now = CREATED * 1000;
        let mut submitted = CallerStartCredentials::default();
        check(&submitted, now)?;
        submitted.threshold_approval_proposal = Some(proposal.clone());
        assert!(check(&submitted, now).is_err());
        submitted.approval_tokens.push(signed.clone());
        check(&submitted, now)?;
        assert!(check(&submitted, now + 30_000).is_err());
        assert!(check_caller_presentation(
            &submitted,
            None,
            &binding,
            &request,
            Some(&requirement),
            now
        )
        .is_err());
        let mut changed = request.clone();
        changed.arguments = serde_json::json!({"amount":101, "currency":"USD"});
        assert!(check_caller_presentation(
            &submitted,
            Some(&authority),
            &binding,
            &changed,
            Some(&requirement),
            now
        )
        .is_err());
        let mut wrong_tenant = request.clone();
        ToolApprovalContext::bind(
            wrong_tenant
                .governed_intent
                .as_mut()
                .ok_or("missing intent")?,
            &request.capability,
            &request.arguments,
            REQUEST,
            requirement.policy_hash(),
            "other-tenant",
        )?;
        assert!(check_caller_presentation(
            &submitted,
            Some(&authority),
            &binding,
            &wrong_tenant,
            Some(&requirement),
            now
        )
        .is_err());
        let other = vote(&proposal, "replacement", CREATED, CREATED + 30)?;
        submitted.approval_tokens[0] = other.clone();
        assert!(check(&submitted, now).is_err());
        submitted.approval_tokens[0] = signed.clone();
        submitted.approval_tokens[0].signature = other.signature;
        assert!(check(&submitted, now).is_err());
        submitted.approval_tokens[0] = signed.clone();
        submitted.threshold_approval_proposal = None;
        assert!(check(&submitted, now).is_err());
        submitted.approval_tokens.clear();
        submitted.approval_token = Some(signed);
        assert!(check(&submitted, now).is_err());
    }
    Ok(())
}

fn context(session: &str) -> TestResult<SecurityInvocationContext> {
    Ok(SecurityInvocationContext::v1(
        SecurityInvocationContextV1::new(
            chio_security_types::ports::TenantId::new(TENANT)?,
            chio_security_types::ports::SessionId::new(session)?,
            chio_security_types::PrincipalId::new("caller")?,
            chio_security_types::ports::IsolationEpochId::new("original-epoch")?,
            chio_security_types::ports::LineageId::new("lineage")?,
            1,
        ),
    ))
}

#[test]
fn optional_caller_context_cannot_replace_the_frozen_identity() -> TestResult {
    let original = context("first")?;
    let changed = context("other")?;
    match_caller_security(None, None)?;
    match_caller_security(None, Some(&original))?;
    match_caller_security(Some(&original), Some(&original))?;
    assert!(match_caller_security(Some(&changed), Some(&original)).is_err());
    assert!(match_caller_security(Some(&changed), None).is_err());
    Ok(())
}
