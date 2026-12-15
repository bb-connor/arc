//! Original threshold route verification at the coordinator boundary.
//! Each host fixture selects the grant, policy and use before presenting
//! any candidate packet. The tests exercise verification without committing to a store.

use super::verify_original_packet;
use crate::admission_operation::{
    immutable_tool_request_hash, AdmissionAuthorityProfileV1, AdmissionAuthorityUse,
    AdmissionAuthorityUse::{Fresh, Historical},
    AdmissionDigest, AdmissionIdentifier, AdmissionOperationBindingInputV1,
    AdmissionOperationBindingV1, AdmissionOperationKind, AdmissionOperationStoreError,
    AdmissionParticipantRequirements, AdmissionRequestBindingV1, AuthenticatedRequestNamespace,
    OriginalThresholdAuthority, OriginalThresholdRoute,
    OriginalThresholdRoute::{CumulativeParked, Direct},
    SideEffectClass,
};
use crate::approval::ToolApprovalContext;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::kernel::key_resolver::KernelKeyResolver;
use crate::receipt_store::ThresholdApprovalReplayReservationV1;
use crate::request_matching::resolve_required_matching_grants;
use crate::runtime::ToolCallRequest;
use crate::threshold_approval::{
    authorization_capability_hash, verify_threshold_approval_proposal,
    ThresholdApprovalProposalVerificationInput,
};
use crate::FrozenSignerIdentityV1;
use chio_core_types::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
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

/// A candidate proposal failed the original authority's own verification.
#[track_caller]
fn assert_fenced<T: std::fmt::Debug>(result: Result<T, crate::KernelError>) {
    assert!(
        matches!(&result, Err(crate::KernelError::AdmissionRecovery(failure))
        if matches!(
            failure.as_ref(),
            crate::admission_operation::AdmissionRecoveryError::Store(
                AdmissionOperationStoreError::Fenced
            )
        )),
        "{result:?}"
    );
}

/// The route, parked identifier or live window differs from the issuance.
#[track_caller]
fn assert_differs<T: std::fmt::Debug>(result: Result<T, crate::KernelError>) {
    assert!(
        matches!(&result, Err(crate::KernelError::DurableAdmission(detail))
            if detail == "threshold evidence differs from the original issuance"),
        "{result:?}"
    );
}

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

struct Fixture {
    binding: AdmissionOperationBindingV1,
    requirement: ThresholdApprovalRequirement,
    pin: KeyId,
    keys: Arc<KernelKeyResolver>,
    signer: RoleSigner,
    proposal: ThresholdApprovalProposal,
    authority: OriginalThresholdAuthority,
}

impl Fixture {
    // An explicit proposal ID can differ from the operation for Direct.
    // None exercises the exact operation ID on either independently selected route.
    fn enroll(
        route: OriginalThresholdRoute,
        usage: AdmissionAuthorityUse,
        proposal_id: Option<&str>,
    ) -> TestResult<Self> {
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
            proposal_id: proposal_id
                .unwrap_or_else(|| binding.operation_id().as_str())
                .into(),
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
        verify_threshold_approval_proposal(
            &ThresholdApprovalProposalVerificationInput {
                request_id: REQUEST,
                governed_intent_hash: &intent_hash,
                subject: &subject_id,
                authorization_capability_hash: binding.authorization_capability_hash().as_str(),
                authorizing_capability_expires_at: request.capability.expires_at,
                governed_operation_expires_at: intent
                    .governed_operation_expires_at()
                    .unwrap_or(u64::MAX),
                policy_hash: requirement.policy_hash(),
                proposal: &proposal,
                expected_policy_authority: &pin,
                keys: keys.as_ref(),
                now: CREATED,
            },
            &requirement,
        )?;
        let authority = OriginalThresholdAuthority::new(
            &binding,
            usage,
            route,
            &proposal,
            &requirement,
            &pin,
            keys.clone(),
        )?;
        assert_eq!(authority.route(), route);
        Ok(Self {
            binding,
            requirement,
            pin,
            keys,
            signer,
            proposal,
            authority,
        })
    }

    fn signed_as(&self, id: &str) -> TestResult<ThresholdApprovalProposal> {
        let mut body = self.proposal.body().clone();
        body.proposal_id = id.into();
        let signed = ThresholdApprovalProposal::sign(body, &self.signer)?;
        assert!(signed.verify_signature(&self.pin, self.keys.as_ref())?);
        Ok(signed)
    }

    fn check(
        &self,
        usage: AdmissionAuthorityUse,
        original: &ThresholdApprovalProposal,
        submitted: Option<&ThresholdApprovalProposal>,
        required: Option<OriginalThresholdRoute>,
    ) -> Result<OriginalThresholdRoute, crate::KernelError> {
        verify_original_packet(
            &self.authority,
            &self.binding,
            usage,
            original,
            &self.requirement,
            submitted,
            required,
        )
    }
}

#[test]
fn direct_accepts_a_distinct_id_but_refuses_even_validly_resigned_substitutions() -> TestResult {
    let host = Fixture::enroll(Direct, Fresh, Some("direct-proposal"))?;
    let proposal = &host.proposal;
    let operation = host.binding.operation_id().as_str();
    assert_ne!(proposal.body().proposal_id, operation);
    assert_eq!(host.check(Fresh, proposal, None, Some(Direct))?, Direct);
    for id in ["other-direct-proposal", operation] {
        let swapped = host.signed_as(id)?;
        assert_fenced(host.check(Fresh, proposal, Some(&swapped), Some(Direct)));
        assert_fenced(host.check(Fresh, &swapped, Some(&swapped), None));
    }
    Ok(())
}

#[test]
fn parked_requires_the_exact_original_operation_id() -> TestResult {
    let host = Fixture::enroll(CumulativeParked, Fresh, None)?;
    let proposal = &host.proposal;
    assert_eq!(
        proposal.body().proposal_id,
        host.binding.operation_id().as_str()
    );
    assert_eq!(
        host.check(Fresh, proposal, None, Some(CumulativeParked))?,
        CumulativeParked
    );
    let other = Fixture::enroll(Direct, Fresh, Some("another-operation"))?;
    let swapped = host.signed_as(other.binding.operation_id().as_str())?;
    assert_ne!(
        swapped.body().proposal_id,
        host.binding.operation_id().as_str()
    );
    assert_fenced(host.check(Fresh, proposal, Some(&swapped), Some(CumulativeParked)));
    assert_differs(host.check(Fresh, &swapped, None, None));

    // Use the same signed body on both sides. The parked ID invariant
    // must hold even if the independent host selected that body in error.
    match OriginalThresholdAuthority::new(
        &host.binding,
        Fresh,
        CumulativeParked,
        &swapped,
        &host.requirement,
        &host.pin,
        host.keys.clone(),
    ) {
        Err(AdmissionOperationStoreError::Fenced) => {}
        Err(other) => return Err(other.into()),
        Ok(mismatched) => {
            assert_differs(verify_original_packet(
                &mismatched,
                &host.binding,
                Fresh,
                &swapped,
                &host.requirement,
                Some(&swapped),
                None,
            ));
        }
    }
    Ok(())
}

#[test]
fn a_coincident_id_never_switches_the_original_route_in_either_direction() -> TestResult {
    for (enrolled, other) in [(Direct, CumulativeParked), (CumulativeParked, Direct)] {
        let host = Fixture::enroll(enrolled, Fresh, None)?;
        let proposal = &host.proposal;
        assert_eq!(
            proposal.body().proposal_id,
            host.binding.operation_id().as_str()
        );
        assert_eq!(host.check(Fresh, proposal, Some(proposal), None)?, enrolled);
        assert_eq!(
            host.check(Fresh, proposal, Some(proposal), Some(enrolled))?,
            enrolled
        );
        assert_differs(host.check(Fresh, proposal, Some(proposal), Some(other)));
    }
    Ok(())
}

#[test]
fn original_packet_cannot_change_fresh_or_historical_use() -> TestResult {
    for (enrolled, other) in [(Fresh, Historical), (Historical, Fresh)] {
        let host = Fixture::enroll(Direct, enrolled, Some("direct-use"))?;
        let proposal = &host.proposal;
        assert_eq!(host.check(enrolled, proposal, None, None)?, Direct);
        assert_fenced(host.check(other, proposal, None, None));
    }
    Ok(())
}

#[test]
fn original_and_submitted_packets_each_need_a_valid_signature_over_the_same_body() -> TestResult {
    for route in [Direct, CumulativeParked] {
        let host = Fixture::enroll(route, Historical, None)?;
        let proposal = &host.proposal;
        let resigned = host.signed_as(&proposal.body().proposal_id)?;
        assert_eq!(proposal.body(), resigned.body());
        assert_ne!(proposal.signature, resigned.signature);
        assert_eq!(
            host.check(Historical, proposal, Some(&resigned), Some(route))?,
            route
        );
        assert_eq!(
            host.check(Historical, &resigned, Some(proposal), Some(route))?,
            route
        );

        let mut invalid = resigned;
        invalid.signature = host.signed_as("different-signed-body")?.signature;
        assert_eq!(invalid.body(), proposal.body());
        assert!(!invalid.verify_signature(&host.pin, host.keys.as_ref())?);
        assert_fenced(host.check(Historical, &invalid, Some(proposal), Some(route)));
        assert_fenced(host.check(Historical, proposal, Some(&invalid), Some(route)));
    }
    Ok(())
}

#[test]
fn original_packet_pins_the_full_requirement_even_when_voters_are_unchanged() -> TestResult {
    let host = Fixture::enroll(CumulativeParked, Fresh, None)?;
    let mut replacement = host.requirement.clone();
    replacement.directory_version = "directory-2".into();
    replacement.validate()?;
    assert_ne!(replacement, host.requirement);
    assert_eq!(
        replacement.eligible_set_digest(),
        host.requirement.eligible_set_digest()
    );
    assert_eq!(
        host.check(Fresh, &host.proposal, None, Some(CumulativeParked))?,
        CumulativeParked
    );
    assert_fenced(verify_original_packet(
        &host.authority,
        &host.binding,
        Fresh,
        &host.proposal,
        &replacement,
        None,
        Some(CumulativeParked),
    ));
    Ok(())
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

impl Fixture {
    // Independently verify the host enrollment before the recovery provider
    // sees it. Neither the presented packet nor a stored hash supplies a key.
    fn original_set(
        &self,
        vote: &GovernedApprovalToken,
    ) -> TestResult<ThresholdApprovalReplayReservationV1> {
        Ok(ThresholdApprovalReplayReservationV1::from_evidence(
            self.proposal.clone(),
            vec![vote.clone()],
            &self.requirement,
            &self.pin,
            self.keys.as_ref(),
        )?)
    }

    fn retain(mut self, set: ThresholdApprovalReplayReservationV1) -> TestResult<Self> {
        self.authority = self.authority.with_retained_set(set)?;
        Ok(self)
    }

    fn recover(
        &self,
        usage: AdmissionAuthorityUse,
        presented: &ThresholdApprovalProposal,
    ) -> Result<ThresholdApprovalReplayReservationV1, AdmissionOperationStoreError> {
        self.authority
            .verify_retained_set(&self.binding, usage, presented, &self.requirement)
    }
}

#[test]
fn recovering_original_votes_requires_independent_custody_and_preserves_the_route() -> TestResult {
    for (route, other) in [(Direct, CumulativeParked), (CumulativeParked, Direct)] {
        let host = Fixture::enroll(route, Fresh, None)?;
        let signed = vote(&host.proposal, "vote-original", CREATED, CREATED + 30)?;
        let original = host.original_set(&signed)?;
        assert!(matches!(
            host.recover(Fresh, &host.proposal),
            Err(AdmissionOperationStoreError::Unavailable(_))
        ));
        let host = host.retain(original.clone())?;
        let recovered = host.recover(Fresh, &host.proposal)?;
        assert_eq!(recovered, original);
        assert_eq!(
            recovered.proposal().body().proposal_id,
            host.binding.operation_id().as_str()
        );
        super::require_route(
            &host.authority,
            &host.binding,
            recovered.proposal(),
            Some(route),
        )?;
        assert_differs(super::require_route(
            &host.authority,
            &host.binding,
            recovered.proposal(),
            Some(other),
        ));
        assert!(matches!(
            host.recover(Historical, &host.proposal),
            Err(AdmissionOperationStoreError::Fenced)
        ));
        assert!(matches!(
            host.authority.with_retained_set(original),
            Err(AdmissionOperationStoreError::Fenced)
        ));
    }
    Ok(())
}

#[test]
fn recovery_verifies_new_signatures_and_keeps_the_original_packets() -> TestResult {
    let host = Fixture::enroll(Direct, Historical, Some("original-direct"))?;
    let signed = vote(&host.proposal, "approved-vote", CREATED, CREATED + 30)?;
    let original = host.original_set(&signed)?;
    let host = host.retain(original.clone())?;
    let resigned = host.signed_as("original-direct")?;
    let revote = vote(&resigned, "approved-vote", CREATED, CREATED + 30)?;
    assert_eq!(resigned.body(), host.proposal.body());
    assert_eq!(revote.body(), signed.body());
    assert_ne!(resigned.signature, host.proposal.signature);
    assert_ne!(revote.signature, signed.signature);
    let replay = host.authority.verify_reservation(
        &host.binding,
        Historical,
        resigned.clone(),
        &host.requirement,
        vec![revote],
    )?;
    assert!(replay.same_verified_set(&original));
    assert_ne!(replay, original);
    assert_eq!(host.recover(Historical, &resigned)?, original);

    let swapped = host.signed_as("another-direct")?;
    assert!(matches!(
        host.recover(Historical, &swapped),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    let mut bad = resigned;
    bad.signature = swapped.signature;
    assert_eq!(bad.body(), original.proposal().body());
    assert!(matches!(
        host.recover(Historical, &bad),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert!(matches!(
        host.recover(Fresh, &host.proposal),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    assert_eq!(host.recover(Historical, &host.proposal)?, original);
    Ok(())
}

#[test]
fn retained_set_rejects_a_valid_replacement_vote_and_a_substituted_signature() -> TestResult {
    let host = Fixture::enroll(CumulativeParked, Fresh, None)?;
    let mut first = vote(&host.proposal, "approved-one", CREATED, CREATED + 30)?;
    let other = vote(&host.proposal, "approved-two", CREATED, CREATED + 30)?;
    let original = host.original_set(&first)?;
    let changed = host.original_set(&other)?;
    assert!(!original.same_verified_set(&changed));
    let host = host.retain(original.clone())?;
    let verify = |candidate| {
        host.authority.verify_reservation(
            &host.binding,
            Fresh,
            host.proposal.clone(),
            &host.requirement,
            vec![candidate],
        )
    };
    assert!(matches!(
        verify(other.clone()),
        Err(AdmissionOperationStoreError::Fenced)
    ));
    let body = first.body();
    first.signature = other.signature;
    assert_eq!(first.body(), body);
    assert!(matches!(
        verify(first),
        Err(AdmissionOperationStoreError::Invariant(_))
    ));
    assert_eq!(host.recover(Fresh, &host.proposal)?, original);
    Ok(())
}

#[test]
fn dispatch_checks_the_exact_millisecond_edges_of_the_retained_vote_and_proposal() -> TestResult {
    for (route, issued, expires) in [
        (Direct, CREATED + 2, CREATED + 30),
        (CumulativeParked, CREATED, CREATED + 60),
    ] {
        let host = Fixture::enroll(route, Fresh, None)?;
        let signed = vote(&host.proposal, "window", issued, expires)?;
        let original = host.original_set(&signed)?;
        let host = host.retain(original.clone())?;
        let recovered = host.recover(Fresh, &host.proposal)?;
        let deadline = recovered.proposal().body().proposal_deadline;
        if route == Direct {
            assert!(issued > CREATED && expires < deadline);
        } else {
            assert_eq!((issued, expires), (CREATED, deadline));
        }
        assert_differs(super::require_live(&recovered, issued * 1000 - 1));
        super::require_live(&recovered, issued * 1000)?;
        super::require_live(&recovered, expires * 1000 - 1)?;
        assert_differs(super::require_live(&recovered, expires * 1000));
        assert_differs(super::require_live(&recovered, deadline * 1000));
        // Evidence remains available for comparison after liveness refusal.
        assert_eq!(host.recover(Fresh, &host.proposal)?, original);
    }
    Ok(())
}
