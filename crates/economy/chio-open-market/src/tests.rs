use crate::authority::OpenMarketAuthority;
use crate::capability::scope::MonetaryAmount;
use crate::crypto::{
    AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleKeyResolver, RoleSigner,
};
use crate::evaluation::{evaluate_open_market_penalty, OpenMarketPenaltyEvaluationRequest};
use crate::evidence::{OpenMarketEvidenceKind, OpenMarketEvidenceReference, OpenMarketFindingCode};
use crate::fee_schedule::{
    build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
    OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope, OpenMarketFeeScheduleArtifact,
    OpenMarketFeeScheduleIssueRequest, SignedOpenMarketFeeSchedule,
    OPEN_MARKET_FEE_SCHEDULE_ARTIFACT_SCHEMA,
};
use crate::fiscal_adapter::{
    verify_fiscal_fee_schedule_binding, FiscalFeeScheduleBinding, FiscalOpenMarketError,
};
use crate::governance::generic::{
    build_generic_governance_case_artifact, build_generic_governance_charter_artifact,
    GenericGovernanceAuthorityScope, GenericGovernanceCaseIssueRequest, GenericGovernanceCaseKind,
    GenericGovernanceCaseState, GenericGovernanceCharterIssueRequest,
    GenericGovernanceEvidenceKind, GenericGovernanceEvidenceReference, SignedGenericGovernanceCase,
    SignedGenericGovernanceCharter,
};
use crate::listing::{
    build_generic_trust_activation_artifact, GenericListingActorKind, GenericListingArtifact,
    GenericListingBoundary, GenericListingCompatibilityReference, GenericListingFreshnessState,
    GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
    GenericNamespaceArtifact, GenericNamespaceLifecycleState, GenericNamespaceOwnership,
    GenericRegistryPublisher, GenericRegistryPublisherRole, GenericTrustActivationDisposition,
    GenericTrustActivationEligibility, GenericTrustActivationIssueRequest,
    GenericTrustActivationReviewContext, GenericTrustAdmissionClass, SignedGenericListing,
    SignedGenericTrustActivation, GENERIC_LISTING_ARTIFACT_SCHEMA,
    GENERIC_NAMESPACE_ARTIFACT_SCHEMA,
};
use crate::penalty::{
    build_open_market_penalty_artifact, OpenMarketAbuseClass, OpenMarketPenaltyAction,
    OpenMarketPenaltyArtifact, OpenMarketPenaltyEffectiveState, OpenMarketPenaltyIssueRequest,
    OpenMarketPenaltyState, SignedOpenMarketPenalty, OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA,
};
use std::sync::Arc;

use chio_test_support::prelude::*;

fn listing_key() -> Keypair {
    Keypair::from_seed(&[31; 32])
}

fn schedule_key() -> Keypair {
    Keypair::from_seed(&[32; 32])
}

fn role_signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn trusted_keys(governance: &Keypair) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, listing_key().public_key()),
        (AuthorityRole::GovernanceAuthority, governance.public_key()),
        (AuthorityRole::OperatorConfig, schedule_key().public_key()),
    ])
    .test_expect("independent market keys")
}

fn authority<'a>(keys: &'a dyn RoleKeyResolver, governance: &Keypair) -> OpenMarketAuthority<'a> {
    let id = governance.public_key().id();
    OpenMarketAuthority {
        keys,
        listing: listing_key().public_key().id(),
        activation: id,
        charter: id,
        case: id,
        fee_schedule: schedule_key().public_key().id(),
        penalty: id,
        prior_penalty: Some(id),
    }
}

fn sample_listing(owner_id: &str) -> SignedGenericListing {
    let signing_keypair = listing_key();
    let namespace = GenericNamespaceArtifact {
        schema: GENERIC_NAMESPACE_ARTIFACT_SCHEMA.to_string(),
        namespace_id: "namespace-registry-chio-example".to_string(),
        lifecycle_state: GenericNamespaceLifecycleState::Active,
        ownership: GenericNamespaceOwnership {
            namespace: "https://registry.chio.example".to_string(),
            owner_id: owner_id.to_string(),
            owner_name: Some("Registry Operator".to_string()),
            registry_url: "https://registry.chio.example".to_string(),
            signer: signing_keypair.public_key().id(),
            registered_at: 100,
            transferred_from_owner_id: None,
        },
        boundary: GenericListingBoundary::default(),
    };
    let listing = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: "listing-demo".to_string(),
        namespace: namespace.ownership.namespace.clone(),
        published_at: 200,
        expires_at: Some(500),
        status: GenericListingStatus::Active,
        namespace_ownership: namespace.ownership.clone(),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: "demo-server".to_string(),
            display_name: Some("Demo Server".to_string()),
            metadata_url: Some("https://registry.chio.example/servers/demo".to_string()),
            resolution_url: None,
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: "cert-check-demo".to_string(),
            source_artifact_sha256: "sha256-demo".to_string(),
        },
        boundary: GenericListingBoundary::default(),
    };
    SignedGenericListing::sign(
        listing,
        &role_signer(AuthorityRole::Subject, &signing_keypair),
    )
    .test_expect("sign listing")
}

fn sample_publisher(owner_id: &str) -> GenericRegistryPublisher {
    GenericRegistryPublisher {
        role: GenericRegistryPublisherRole::Origin,
        operator_id: owner_id.to_string(),
        operator_name: Some("Registry Operator".to_string()),
        registry_url: "https://registry.chio.example".to_string(),
        upstream_registry_urls: Vec::new(),
    }
}

fn sample_activation(
    owner_id: &str,
    signing_keypair: &Keypair,
    listing: &SignedGenericListing,
) -> SignedGenericTrustActivation {
    let side_keys =
        KeySet::from_untrusted_keys([listing_key().public_key()]).test_expect("listing key");
    let artifact = build_generic_trust_activation_artifact(
        &side_keys,
        owner_id,
        Some("Registry Operator".to_string()),
        &GenericTrustActivationIssueRequest {
            listing: listing.clone(),
            admission_class: GenericTrustAdmissionClass::BondBacked,
            disposition: GenericTrustActivationDisposition::Approved,
            eligibility: GenericTrustActivationEligibility {
                allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
                allowed_publisher_roles: vec![GenericRegistryPublisherRole::Origin],
                allowed_statuses: vec![GenericListingStatus::Active],
                require_fresh_listing: true,
                require_bond_backing: true,
                required_listing_operator_ids: vec![owner_id.to_string()],
                policy_reference: Some("policy/open-market/default".to_string()),
            },
            review_context: GenericTrustActivationReviewContext {
                publisher: sample_publisher(owner_id),
                freshness: GenericListingReplicaFreshness {
                    state: GenericListingFreshnessState::Fresh,
                    age_secs: 0,
                    max_age_secs: 300,
                    valid_until: 500,
                    generated_at: 200,
                },
            },
            requested_by: "ops@chio.example".to_string(),
            reviewed_by: Some("reviewer@chio.example".to_string()),
            requested_at: Some(200),
            reviewed_at: Some(201),
            expires_at: Some(450),
            note: None,
        },
        200,
    )
    .test_expect("build activation");
    SignedGenericTrustActivation::sign(
        artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, signing_keypair),
    )
    .test_expect("sign activation")
}

fn sample_charter(owner_id: &str, signing_keypair: &Keypair) -> SignedGenericGovernanceCharter {
    let artifact = build_generic_governance_charter_artifact(
        owner_id,
        Some("Registry Operator".to_string()),
        &GenericGovernanceCharterIssueRequest {
            authority_scope: GenericGovernanceAuthorityScope {
                namespace: "https://registry.chio.example".to_string(),
                allowed_listing_operator_ids: vec![owner_id.to_string()],
                allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
                policy_reference: Some("policy/governance/default".to_string()),
            },
            allowed_case_kinds: vec![
                GenericGovernanceCaseKind::Sanction,
                GenericGovernanceCaseKind::Appeal,
            ],
            escalation_operator_ids: Vec::new(),
            issued_by: "governance@chio.example".to_string(),
            issued_at: Some(202),
            expires_at: Some(600),
            note: None,
        },
        202,
    )
    .test_expect("build charter");
    SignedGenericGovernanceCharter::sign(
        artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, signing_keypair),
    )
    .test_expect("sign charter")
}

fn sample_sanction_case(
    owner_id: &str,
    signing_keypair: &Keypair,
    listing: &SignedGenericListing,
    activation: &SignedGenericTrustActivation,
    charter: &SignedGenericGovernanceCharter,
) -> SignedGenericGovernanceCase {
    let artifact = build_generic_governance_case_artifact(
        owner_id,
        &GenericGovernanceCaseIssueRequest {
            charter: charter.clone(),
            listing: listing.clone(),
            activation: Some(activation.clone()),
            kind: GenericGovernanceCaseKind::Sanction,
            state: GenericGovernanceCaseState::Enforced,
            subject_operator_id: Some(owner_id.to_string()),
            escalated_to_operator_ids: Vec::new(),
            evidence_refs: vec![GenericGovernanceEvidenceReference {
                kind: GenericGovernanceEvidenceKind::TrustActivation,
                reference_id: activation.body.activation_id.clone(),
                uri: None,
                sha256: None,
            }],
            appeal_of_case_id: None,
            supersedes_case_id: None,
            issued_by: "governance@chio.example".to_string(),
            opened_at: Some(203),
            updated_at: Some(203),
            expires_at: Some(500),
            note: None,
        },
        &trusted_keys(signing_keypair),
        203,
    )
    .test_expect("build case");
    SignedGenericGovernanceCase::sign(
        artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, signing_keypair),
    )
    .test_expect("sign case")
}

fn sample_fee_schedule(owner_id: &str, signing_keypair: &Keypair) -> SignedOpenMarketFeeSchedule {
    let artifact = build_open_market_fee_schedule_artifact(
        owner_id,
        Some("Registry Operator".to_string()),
        &OpenMarketFeeScheduleIssueRequest {
            scope: OpenMarketEconomicsScope {
                namespace: "https://registry.chio.example".to_string(),
                allowed_listing_operator_ids: vec![owner_id.to_string()],
                allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
                allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
                policy_reference: Some("policy/open-market/default".to_string()),
            },
            publication_fee: MonetaryAmount {
                units: 100,
                currency: "USD".to_string(),
            },
            dispute_fee: MonetaryAmount {
                units: 2500,
                currency: "USD".to_string(),
            },
            market_participation_fee: MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            },
            bond_requirements: vec![OpenMarketBondRequirement {
                bond_class: OpenMarketBondClass::Listing,
                required_amount: MonetaryAmount {
                    units: 5000,
                    currency: "USD".to_string(),
                },
                collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
                slashable: true,
            }],
            issued_by: "market@chio.example".to_string(),
            issued_at: Some(202),
            expires_at: Some(600),
            note: None,
        },
        202,
    )
    .test_expect("build fee schedule");
    SignedOpenMarketFeeSchedule::sign(
        artifact,
        &role_signer(AuthorityRole::OperatorConfig, signing_keypair),
    )
    .test_expect("sign fee schedule")
}

fn sample_penalty_issue_request(
    owner_id: &str,
    fee_schedule: SignedOpenMarketFeeSchedule,
    charter: SignedGenericGovernanceCharter,
    case: SignedGenericGovernanceCase,
    listing: SignedGenericListing,
    activation: Option<SignedGenericTrustActivation>,
) -> OpenMarketPenaltyIssueRequest {
    OpenMarketPenaltyIssueRequest {
        fee_schedule,
        charter,
        case,
        listing,
        activation,
        abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
        bond_class: OpenMarketBondClass::Listing,
        action: OpenMarketPenaltyAction::SlashBond,
        state: OpenMarketPenaltyState::Enforced,
        penalty_amount: MonetaryAmount {
            units: 2500,
            currency: "USD".to_string(),
        },
        evidence_refs: vec![OpenMarketEvidenceReference {
            kind: OpenMarketEvidenceKind::GovernanceCase,
            reference_id: "case-ref".to_string(),
            uri: None,
            sha256: None,
        }],
        subject_operator_id: Some(owner_id.to_string()),
        supersedes_penalty_id: None,
        issued_by: "market@chio.example".to_string(),
        opened_at: Some(204),
        updated_at: Some(204),
        expires_at: Some(500),
        note: None,
    }
}

#[test]
fn open_market_evaluation_applies_fee_schedule_and_slash_penalty() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &OpenMarketPenaltyIssueRequest {
            fee_schedule: fee_schedule.clone(),
            charter: charter.clone(),
            case: governance_case.clone(),
            listing: listing.clone(),
            activation: Some(activation.clone()),
            abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
            bond_class: OpenMarketBondClass::Listing,
            action: OpenMarketPenaltyAction::SlashBond,
            state: OpenMarketPenaltyState::Enforced,
            penalty_amount: MonetaryAmount {
                units: 2500,
                currency: "USD".to_string(),
            },
            evidence_refs: vec![OpenMarketEvidenceReference {
                kind: OpenMarketEvidenceKind::GovernanceCase,
                reference_id: governance_case.body.case_id.clone(),
                uri: None,
                sha256: None,
            }],
            subject_operator_id: Some(owner_id.to_string()),
            supersedes_penalty_id: None,
            issued_by: "market@chio.example".to_string(),
            opened_at: Some(204),
            updated_at: Some(204),
            expires_at: Some(500),
            note: None,
        },
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign penalty");

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(activation),
            charter,
            case: governance_case,
            penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert_eq!(
        evaluation.effective_state,
        OpenMarketPenaltyEffectiveState::BondSlashed
    );
    assert!(evaluation.blocks_admission);
    assert!(evaluation.findings.is_empty());
    assert_eq!(
        evaluation
            .publication_fee
            .as_ref()
            .test_expect("publication fee")
            .units,
        100
    );
    assert_eq!(
        evaluation
            .bond_requirement
            .as_ref()
            .test_expect("bond requirement")
            .bond_class,
        OpenMarketBondClass::Listing
    );
}

#[test]
fn penalty_issue_and_evaluation_require_the_activated_listing_body() {
    chio_test_support::stack::on_big_stack(|| {
        use crate::authority::{verify_signed_activation, verify_signed_listing};
        use crate::crypto::AuthorityRole::{GovernanceAuthority, OperatorConfig, Subject};

        let owner = "https://registry.chio.example";
        let governance = Keypair::from_seed(&[7; 32]);
        let replacement = Keypair::from_seed(&[33; 32]);
        let keys = DisjointRoleKeys::from_pins([
            (Subject, listing_key().public_key()),
            (Subject, replacement.public_key()),
            (GovernanceAuthority, governance.public_key()),
            (OperatorConfig, schedule_key().public_key()),
        ])
        .test_expect("independently enrolled listing owners");
        let original = authority(&keys, &governance);
        let rotated = OpenMarketAuthority {
            listing: replacement.public_key().id(),
            ..original
        };

        let listing = sample_listing(owner);
        let activation = sample_activation(owner, &governance, &listing);
        let charter = sample_charter(owner, &governance);
        let case = sample_sanction_case(owner, &governance, &listing, &activation, &charter);
        let resigned =
            SignedGenericListing::sign(listing.body.clone(), &role_signer(Subject, &listing_key()))
                .test_expect("re-sign the activated listing");
        verify_signed_listing(&resigned, &original).test_expect("original listing owner");
        verify_signed_activation(&activation, &original).test_expect("valid activation");
        let mut issue = sample_penalty_issue_request(
            owner,
            sample_fee_schedule(owner, &schedule_key()),
            charter,
            case,
            resigned,
            Some(activation.clone()),
        );
        issue
            .validate(&original)
            .test_expect("unchanged listing body");
        let penalty = build_open_market_penalty_artifact(owner, &issue, 204, &original)
            .test_expect("issue for re-signed listing");
        let mut request = OpenMarketPenaltyEvaluationRequest {
            fee_schedule: issue.fee_schedule.clone(),
            listing: issue.listing.clone(),
            current_publisher: sample_publisher(owner),
            activation: issue.activation.clone(),
            charter: issue.charter.clone(),
            case: issue.case.clone(),
            penalty: SignedOpenMarketPenalty::sign(
                penalty,
                &role_signer(GovernanceAuthority, &governance),
            )
            .test_expect("sign original penalty"),
            prior_penalty: None,
            evaluated_at: Some(205),
        };
        let accepted = evaluate_open_market_penalty(&request, 205, &original)
            .test_expect("evaluate re-signed listing");
        assert!(accepted.findings.is_empty());
        assert_eq!(
            accepted.effective_state,
            OpenMarketPenaltyEffectiveState::BondSlashed
        );
        assert!(accepted.blocks_admission);

        // Only the ownership signer changes in the body. The activation and penalty stay fixed.
        let mut body = listing.body;
        body.namespace_ownership.signer = replacement.public_key().id();
        let changed = SignedGenericListing::sign(body, &role_signer(Subject, &replacement))
            .test_expect("sign as replacement owner");
        verify_signed_listing(&changed, &rotated).test_expect("independently pinned replacement");
        verify_signed_activation(&activation, &rotated)
            .test_expect("original activation still verifies");
        issue.listing = changed.clone();
        request.listing = changed;

        let mismatch = "trust activation does not match the current listing";
        let validation = issue.validate(&rotated);
        let issuance = build_open_market_penalty_artifact(owner, &issue, 204, &rotated);
        let rejected = evaluate_open_market_penalty(&request, 205, &rotated)
            .test_expect("evaluate replacement with stale activation");
        assert_eq!(
            validation.test_expect_err("reject stale activation"),
            mismatch
        );
        assert_eq!(
            issuance.test_expect_err("refuse penalty issuance"),
            mismatch
        );
        assert_eq!(rejected.findings.len(), 1);
        let finding = rejected.findings.first().test_expect("activation finding");
        assert_eq!(finding.code, OpenMarketFindingCode::ActivationMismatch);
        assert_eq!(finding.message, mismatch);
        assert_eq!(
            rejected.effective_state,
            OpenMarketPenaltyEffectiveState::Clear
        );
        assert!(!rejected.blocks_admission);
    });
}

#[test]
fn penalty_issue_checks_each_activation_claim_even_with_the_right_listing_hash() {
    chio_test_support::stack::on_big_stack(|| {
        let owner = "https://registry.chio.example";
        let governance = Keypair::from_seed(&[7; 32]);
        let keys = trusted_keys(&governance);
        let pins = authority(&keys, &governance);
        let listing = sample_listing(owner);
        let activation = sample_activation(owner, &governance, &listing);
        let charter = sample_charter(owner, &governance);
        let case = sample_sanction_case(owner, &governance, &listing, &activation, &charter);
        let mut issue = sample_penalty_issue_request(
            owner,
            sample_fee_schedule(owner, &schedule_key()),
            charter,
            case,
            listing,
            None,
        );
        let signer = role_signer(AuthorityRole::GovernanceAuthority, &governance);
        let mut check = |body| {
            let signed = SignedGenericTrustActivation::sign(body, &signer)
                .test_expect("sign activation claim");
            crate::authority::verify_signed_activation(&signed, &pins)
                .test_expect("verify activation independently");
            issue.activation = Some(signed);
            issue.validate(&pins)
        };
        let mut equivalent = activation.body.clone();
        equivalent.namespace.push('/');
        check(equivalent).test_expect("normalize namespace trailing slash");

        let mut other_id = activation.body.clone();
        other_id.listing_id.push_str("-other");
        let mut other_namespace = activation.body.clone();
        other_namespace.namespace.push_str("/other");
        let mut other_time = activation.body;
        other_time.listing_published_at += 1;
        for claim in [other_id, other_namespace, other_time] {
            assert_eq!(
                check(claim).test_expect_err("reject stale activation claim"),
                "trust activation does not match the current listing"
            );
        }
    });
}

#[test]
fn open_market_penalty_issue_accepts_rotated_trusted_authority_signers() {
    let previous_keypair = Keypair::from_seed(&[7_u8; 32]);
    let current_keypair = Keypair::from_seed(&[8_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &current_keypair, &listing);
    let charter = sample_charter(owner_id, &current_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &current_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let request = sample_penalty_issue_request(
        owner_id,
        fee_schedule,
        charter,
        governance_case,
        listing,
        Some(activation),
    );

    // The case retains the earlier authority's signature after rotation.
    let mut request = request;
    request.case = SignedGenericGovernanceCase::sign(
        request.case.body,
        &role_signer(AuthorityRole::GovernanceAuthority, &previous_keypair),
    )
    .test_expect("previous signer");
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, listing_key().public_key()),
        (
            AuthorityRole::GovernanceAuthority,
            previous_keypair.public_key(),
        ),
        (
            AuthorityRole::GovernanceAuthority,
            current_keypair.public_key(),
        ),
        (AuthorityRole::OperatorConfig, schedule_key().public_key()),
    ])
    .test_expect("rotated authority keys");
    let mut policy = authority(&keys, &current_keypair);
    assert!(build_open_market_penalty_artifact(owner_id, &request, 204, &policy).is_err());
    policy.case = previous_keypair.public_key().id();
    let artifact = build_open_market_penalty_artifact(owner_id, &request, 204, &policy)
        .test_expect("rotated trusted signer set should issue penalty");

    assert_eq!(artifact.governing_operator_id, owner_id);
}

#[test]
fn open_market_evaluation_rejects_expired_fee_schedule() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let mut fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    fee_schedule.body.expires_at = Some(204);
    let fee_schedule = SignedOpenMarketFeeSchedule::sign(
        fee_schedule.body,
        &role_signer(AuthorityRole::OperatorConfig, &schedule_key()),
    )
    .test_expect("resign");
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &OpenMarketPenaltyIssueRequest {
            fee_schedule: fee_schedule.clone(),
            charter: charter.clone(),
            case: governance_case.clone(),
            listing: listing.clone(),
            activation: Some(activation.clone()),
            abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
            bond_class: OpenMarketBondClass::Listing,
            action: OpenMarketPenaltyAction::HoldBond,
            state: OpenMarketPenaltyState::Enforced,
            penalty_amount: MonetaryAmount {
                units: 1000,
                currency: "USD".to_string(),
            },
            evidence_refs: vec![OpenMarketEvidenceReference {
                kind: OpenMarketEvidenceKind::GovernanceCase,
                reference_id: governance_case.body.case_id.clone(),
                uri: None,
                sha256: None,
            }],
            subject_operator_id: Some(owner_id.to_string()),
            supersedes_penalty_id: None,
            issued_by: "market@chio.example".to_string(),
            opened_at: Some(204),
            updated_at: Some(204),
            expires_at: Some(500),
            note: None,
        },
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign penalty");

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(activation),
            charter,
            case: governance_case,
            penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert_eq!(evaluation.findings.len(), 1);
    assert_eq!(
        evaluation.findings[0].code,
        OpenMarketFindingCode::FeeScheduleExpired
    );
}

#[test]
fn open_market_evaluation_rejects_missing_bond_requirement() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let artifact = build_open_market_fee_schedule_artifact(
        owner_id,
        Some("Registry Operator".to_string()),
        &OpenMarketFeeScheduleIssueRequest {
            scope: OpenMarketEconomicsScope {
                namespace: "https://registry.chio.example".to_string(),
                allowed_listing_operator_ids: vec![owner_id.to_string()],
                allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
                allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
                policy_reference: Some("policy/open-market/default".to_string()),
            },
            publication_fee: MonetaryAmount {
                units: 100,
                currency: "USD".to_string(),
            },
            dispute_fee: MonetaryAmount {
                units: 2500,
                currency: "USD".to_string(),
            },
            market_participation_fee: MonetaryAmount {
                units: 500,
                currency: "USD".to_string(),
            },
            bond_requirements: vec![OpenMarketBondRequirement {
                bond_class: OpenMarketBondClass::Dispute,
                required_amount: MonetaryAmount {
                    units: 5000,
                    currency: "USD".to_string(),
                },
                collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
                slashable: true,
            }],
            issued_by: "market@chio.example".to_string(),
            issued_at: Some(202),
            expires_at: Some(600),
            note: None,
        },
        202,
    )
    .test_expect("build fee schedule");
    let fee_schedule = SignedOpenMarketFeeSchedule::sign(
        artifact,
        &role_signer(AuthorityRole::OperatorConfig, &schedule_key()),
    )
    .test_expect("sign fee schedule");
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &OpenMarketPenaltyIssueRequest {
            fee_schedule: fee_schedule.clone(),
            charter: charter.clone(),
            case: governance_case.clone(),
            listing: listing.clone(),
            activation: Some(activation.clone()),
            abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
            bond_class: OpenMarketBondClass::Listing,
            action: OpenMarketPenaltyAction::HoldBond,
            state: OpenMarketPenaltyState::Enforced,
            penalty_amount: MonetaryAmount {
                units: 1000,
                currency: "USD".to_string(),
            },
            evidence_refs: vec![OpenMarketEvidenceReference {
                kind: OpenMarketEvidenceKind::GovernanceCase,
                reference_id: governance_case.body.case_id.clone(),
                uri: None,
                sha256: None,
            }],
            subject_operator_id: Some(owner_id.to_string()),
            supersedes_penalty_id: None,
            issued_by: "market@chio.example".to_string(),
            opened_at: Some(204),
            updated_at: Some(204),
            expires_at: Some(500),
            note: None,
        },
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign penalty");

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(activation),
            charter,
            case: governance_case,
            penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert_eq!(evaluation.findings.len(), 1);
    assert_eq!(
        evaluation.findings[0].code,
        OpenMarketFindingCode::BondRequirementMissing
    );
}

#[test]
fn open_market_penalty_issue_rejects_non_local_activation_authority() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let mut forged_activation_body = activation.body.clone();
    forged_activation_body.local_operator_id = "https://remote.chio.example".to_string();
    forged_activation_body.local_operator_name = Some("Remote Operator".to_string());
    let forged_activation = SignedGenericTrustActivation::sign(
        forged_activation_body,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign forged activation");
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());

    let error = build_open_market_penalty_artifact(
        owner_id,
        &OpenMarketPenaltyIssueRequest {
            fee_schedule,
            charter,
            case: governance_case.clone(),
            listing,
            activation: Some(forged_activation),
            abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
            bond_class: OpenMarketBondClass::Listing,
            action: OpenMarketPenaltyAction::SlashBond,
            state: OpenMarketPenaltyState::Enforced,
            penalty_amount: MonetaryAmount {
                units: 2500,
                currency: "USD".to_string(),
            },
            evidence_refs: vec![OpenMarketEvidenceReference {
                kind: OpenMarketEvidenceKind::GovernanceCase,
                reference_id: governance_case.body.case_id,
                uri: None,
                sha256: None,
            }],
            subject_operator_id: Some(owner_id.to_string()),
            supersedes_penalty_id: None,
            issued_by: "market@chio.example".to_string(),
            opened_at: Some(204),
            updated_at: Some(204),
            expires_at: Some(500),
            note: None,
        },
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect_err("non-local activation authority rejected");
    assert!(error.contains("issued by the governing operator"));
}

#[test]
fn open_market_evaluation_rejects_non_local_activation_authority() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &OpenMarketPenaltyIssueRequest {
            fee_schedule: fee_schedule.clone(),
            charter: charter.clone(),
            case: governance_case.clone(),
            listing: listing.clone(),
            activation: Some(activation.clone()),
            abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
            bond_class: OpenMarketBondClass::Listing,
            action: OpenMarketPenaltyAction::SlashBond,
            state: OpenMarketPenaltyState::Enforced,
            penalty_amount: MonetaryAmount {
                units: 2500,
                currency: "USD".to_string(),
            },
            evidence_refs: vec![OpenMarketEvidenceReference {
                kind: OpenMarketEvidenceKind::GovernanceCase,
                reference_id: governance_case.body.case_id.clone(),
                uri: None,
                sha256: None,
            }],
            subject_operator_id: Some(owner_id.to_string()),
            supersedes_penalty_id: None,
            issued_by: "market@chio.example".to_string(),
            opened_at: Some(204),
            updated_at: Some(204),
            expires_at: Some(500),
            note: None,
        },
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign penalty");
    let mut forged_activation_body = activation.body.clone();
    forged_activation_body.local_operator_id = "https://remote.chio.example".to_string();
    forged_activation_body.local_operator_name = Some("Remote Operator".to_string());
    let forged_activation = SignedGenericTrustActivation::sign(
        forged_activation_body,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign forged activation");

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(forged_activation),
            charter,
            case: governance_case,
            penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert_eq!(evaluation.findings.len(), 1);
    assert_eq!(
        evaluation.findings[0].code,
        OpenMarketFindingCode::ActivationMismatch
    );
}

#[test]
fn open_market_scope_rejects_blank_operator_ids() {
    let error = OpenMarketEconomicsScope {
        namespace: "https://registry.chio.example".to_string(),
        allowed_listing_operator_ids: vec!["   ".to_string()],
        allowed_actor_kinds: Vec::new(),
        allowed_admission_classes: Vec::new(),
        policy_reference: None,
    }
    .validate()
    .test_expect_err("blank operator ids rejected");

    assert!(error.contains("scope.allowed_listing_operator_ids[0]"));
}

#[test]
fn open_market_evidence_reference_rejects_invalid_sha256() {
    let error = OpenMarketEvidenceReference {
        kind: OpenMarketEvidenceKind::External,
        reference_id: "incident-1".to_string(),
        uri: None,
        sha256: Some("not-a-digest".to_string()),
    }
    .validate("evidence")
    .test_expect_err("invalid evidence sha256 rejected");

    assert!(error.contains("evidence.sha256"));
}

#[test]
fn open_market_fee_schedule_validate_rejects_namespace_mismatch() {
    let error = OpenMarketFeeScheduleArtifact {
        schema: OPEN_MARKET_FEE_SCHEDULE_ARTIFACT_SCHEMA.to_string(),
        fee_schedule_id: "fee-1".to_string(),
        namespace: "https://registry.chio.example".to_string(),
        governing_operator_id: "https://registry.chio.example".to_string(),
        governing_operator_name: Some("Registry Operator".to_string()),
        scope: OpenMarketEconomicsScope {
            namespace: "https://different.chio.example".to_string(),
            allowed_listing_operator_ids: vec!["https://registry.chio.example".to_string()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
            policy_reference: None,
        },
        publication_fee: MonetaryAmount {
            units: 100,
            currency: "USD".to_string(),
        },
        dispute_fee: MonetaryAmount {
            units: 2500,
            currency: "USD".to_string(),
        },
        market_participation_fee: MonetaryAmount {
            units: 500,
            currency: "USD".to_string(),
        },
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: MonetaryAmount {
                units: 5000,
                currency: "USD".to_string(),
            },
            collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
            slashable: true,
        }],
        issued_at: 100,
        expires_at: Some(200),
        issued_by: "market@chio.example".to_string(),
        note: None,
    }
    .validate()
    .test_expect_err("namespace mismatch rejected");

    assert!(error.contains("namespace must match scope namespace"));
}

#[test]
fn open_market_fee_schedule_issue_request_requires_bond_requirements() {
    let error = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "https://registry.chio.example".to_string(),
            allowed_listing_operator_ids: vec!["https://registry.chio.example".to_string()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
            policy_reference: None,
        },
        publication_fee: MonetaryAmount {
            units: 100,
            currency: "USD".to_string(),
        },
        dispute_fee: MonetaryAmount {
            units: 2500,
            currency: "USD".to_string(),
        },
        market_participation_fee: MonetaryAmount {
            units: 500,
            currency: "USD".to_string(),
        },
        bond_requirements: Vec::new(),
        issued_by: "market@chio.example".to_string(),
        issued_at: Some(202),
        expires_at: Some(600),
        note: None,
    }
    .validate()
    .test_expect_err("bond requirements required");

    assert!(error.contains("bond_requirements must not be empty"));
}

#[test]
fn open_market_penalty_validate_requires_reverse_slash_metadata() {
    let error = OpenMarketPenaltyArtifact {
        schema: OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA.to_string(),
        penalty_id: "penalty-1".to_string(),
        fee_schedule_id: "fee-1".to_string(),
        charter_id: "charter-1".to_string(),
        case_id: "case-1".to_string(),
        governing_operator_id: "https://registry.chio.example".to_string(),
        namespace: "https://registry.chio.example".to_string(),
        listing_id: "listing-demo".to_string(),
        activation_id: Some("activation-1".to_string()),
        subject_operator_id: Some("https://registry.chio.example".to_string()),
        abuse_class: OpenMarketAbuseClass::UnverifiableListingBehavior,
        bond_class: OpenMarketBondClass::Listing,
        action: OpenMarketPenaltyAction::ReverseSlash,
        state: OpenMarketPenaltyState::Enforced,
        penalty_amount: MonetaryAmount {
            units: 2500,
            currency: "USD".to_string(),
        },
        opened_at: 100,
        updated_at: 100,
        expires_at: Some(200),
        evidence_refs: vec![OpenMarketEvidenceReference {
            kind: OpenMarketEvidenceKind::GovernanceCase,
            reference_id: "case-1".to_string(),
            uri: None,
            sha256: None,
        }],
        supersedes_penalty_id: None,
        issued_by: "market@chio.example".to_string(),
        note: None,
    }
    .validate()
    .test_expect_err("reverse slash metadata required");

    assert!(error.contains("requires supersedes_penalty_id"));
}

#[test]
fn open_market_penalty_issue_request_rejects_invalid_fee_schedule_signature() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let mut tampered_fee_schedule = fee_schedule.clone();
    tampered_fee_schedule.body.publication_fee.units += 1;

    let error = sample_penalty_issue_request(
        owner_id,
        tampered_fee_schedule,
        charter,
        governance_case,
        listing,
        Some(activation),
    )
    .validate(&authority(
        &trusted_keys(&signing_keypair),
        &signing_keypair,
    ))
    .test_expect_err("tampered fee schedule rejected");

    assert!(error.contains("fee schedule signature is invalid"));
}

#[test]
fn open_market_penalty_issue_request_rejects_mismatched_authority_signer() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let attacker_keypair = Keypair::from_seed(&[8_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let forged_charter = SignedGenericGovernanceCharter::sign(
        charter.body.clone(),
        &role_signer(AuthorityRole::GovernanceAuthority, &attacker_keypair),
    )
    .test_expect("sign forged charter");
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());

    let request = sample_penalty_issue_request(
        owner_id,
        fee_schedule,
        forged_charter,
        governance_case,
        listing,
        Some(activation),
    );

    let error = build_open_market_penalty_artifact(
        owner_id,
        &request,
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect_err("mismatched governing signer rejected");

    assert!(error.contains("governing authority signer"));
}

#[test]
fn build_open_market_fee_schedule_artifact_uses_request_issued_at() {
    let owner_id = "https://registry.chio.example";
    let mut request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "https://registry.chio.example".to_string(),
            allowed_listing_operator_ids: vec![owner_id.to_string()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            allowed_admission_classes: vec![GenericTrustAdmissionClass::BondBacked],
            policy_reference: Some("policy/open-market/default".to_string()),
        },
        publication_fee: MonetaryAmount {
            units: 100,
            currency: "USD".to_string(),
        },
        dispute_fee: MonetaryAmount {
            units: 2500,
            currency: "USD".to_string(),
        },
        market_participation_fee: MonetaryAmount {
            units: 500,
            currency: "USD".to_string(),
        },
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: MonetaryAmount {
                units: 5000,
                currency: "USD".to_string(),
            },
            collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
            slashable: true,
        }],
        issued_by: "market@chio.example".to_string(),
        issued_at: Some(777),
        expires_at: Some(900),
        note: None,
    };
    let artifact = build_open_market_fee_schedule_artifact(
        owner_id,
        Some("Registry Operator".to_string()),
        &request,
        202,
    )
    .test_expect("build fee schedule");

    assert_eq!(artifact.issued_at, 777);
    assert_eq!(artifact.governing_operator_id, owner_id);
    assert!(artifact.fee_schedule_id.starts_with("market-fee-"));
    request.issued_at = Some(778);
    let changed = build_open_market_fee_schedule_artifact(
        owner_id,
        Some("Registry Operator".to_string()),
        &request,
        202,
    )
    .test_expect("build changed fee schedule");
    assert_ne!(artifact.fee_schedule_id, changed.fee_schedule_id);
}

#[test]
fn fiscal_fee_schedule_binding_requires_the_exact_signed_envelope_and_body() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let schedule = sample_fee_schedule("https://registry.chio.example", &schedule_key());
    let keys = trusted_keys(&signing_keypair);
    let mut policy = authority(&keys, &signing_keypair);
    let binding = FiscalFeeScheduleBinding {
        fiscal_schedule_id: "fiscal-schedule-1".to_owned(),
        fee_schedule_ref: schedule
            .body_ref()
            .test_expect("fee schedule body reference"),
    };
    verify_fiscal_fee_schedule_binding(
        &schedule,
        &binding,
        "fiscal-schedule-1",
        &schedule.body,
        &policy,
    )
    .test_expect("verify exact fiscal binding");

    let mut mismatched_body = schedule.body.clone();
    mismatched_body.publication_fee.units += 1;
    assert!(matches!(
        verify_fiscal_fee_schedule_binding(
            &schedule,
            &binding,
            "fiscal-schedule-1",
            &mismatched_body,
            &policy,
        ),
        Err(FiscalOpenMarketError::BindingMismatch)
    ));

    let wrong_signer = Keypair::from_seed(&[8_u8; 32]);
    policy.fee_schedule = wrong_signer.public_key().id();
    assert!(matches!(
        verify_fiscal_fee_schedule_binding(
            &schedule,
            &binding,
            "fiscal-schedule-1",
            &schedule.body,
            &policy,
        ),
        Err(FiscalOpenMarketError::InvalidFeeSchedule(_))
    ));
}

#[test]
fn open_market_evaluation_rejects_invalid_penalty_signature() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &sample_penalty_issue_request(
            owner_id,
            fee_schedule.clone(),
            charter.clone(),
            governance_case.clone(),
            listing.clone(),
            Some(activation.clone()),
        ),
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &signing_keypair),
    )
    .test_expect("sign penalty");
    let mut tampered_penalty = penalty.clone();
    tampered_penalty.body.note = Some("tampered".to_string());

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(activation),
            charter,
            case: governance_case,
            penalty: tampered_penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert_eq!(evaluation.findings.len(), 1);
    assert!(!evaluation.blocks_admission);
    assert_eq!(
        evaluation.effective_state,
        OpenMarketPenaltyEffectiveState::Clear
    );
    assert_eq!(
        evaluation.findings[0].code,
        OpenMarketFindingCode::PenaltyUnverifiable
    );
}

#[test]
fn open_market_evaluation_rejects_mismatched_authority_signer() {
    let signing_keypair = Keypair::from_seed(&[7_u8; 32]);
    let attacker_keypair = Keypair::from_seed(&[8_u8; 32]);
    let owner_id = "https://registry.chio.example";
    let listing = sample_listing(owner_id);
    let activation = sample_activation(owner_id, &signing_keypair, &listing);
    let charter = sample_charter(owner_id, &signing_keypair);
    let governance_case =
        sample_sanction_case(owner_id, &signing_keypair, &listing, &activation, &charter);
    let fee_schedule = sample_fee_schedule(owner_id, &schedule_key());
    let penalty_artifact = build_open_market_penalty_artifact(
        owner_id,
        &sample_penalty_issue_request(
            owner_id,
            fee_schedule.clone(),
            charter.clone(),
            governance_case.clone(),
            listing.clone(),
            Some(activation.clone()),
        ),
        204,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("build penalty");
    let forged_penalty = SignedOpenMarketPenalty::sign(
        penalty_artifact,
        &role_signer(AuthorityRole::GovernanceAuthority, &attacker_keypair),
    )
    .test_expect("sign forged penalty");

    let evaluation = evaluate_open_market_penalty(
        &OpenMarketPenaltyEvaluationRequest {
            fee_schedule,
            listing,
            current_publisher: sample_publisher(owner_id),
            activation: Some(activation),
            charter,
            case: governance_case,
            penalty: forged_penalty,
            prior_penalty: None,
            evaluated_at: Some(205),
        },
        205,
        &authority(&trusted_keys(&signing_keypair), &signing_keypair),
    )
    .test_expect("evaluate open market");

    assert!(!evaluation.blocks_admission);
    assert_eq!(
        evaluation.effective_state,
        OpenMarketPenaltyEffectiveState::Clear
    );
    assert_eq!(evaluation.findings.len(), 1);
    assert_eq!(
        evaluation.findings[0].code,
        OpenMarketFindingCode::GovernanceCaseAuthorityInvalid
    );
    assert!(evaluation.findings[0]
        .message
        .contains("governing authority signer"));
}

#[test]
fn authority_verifier_refuses_an_artifact_outside_the_trusted_role_set() {
    use crate::authority::{
        verify_signed_activation, verify_signed_case, verify_signed_charter,
        verify_signed_fee_schedule, verify_signed_listing, verify_signed_penalty,
        verify_signed_prior_penalty, AuthorityError,
    };
    use chio_core_types::Error;

    let owner = "https://registry.chio.example";
    let governance = Keypair::from_seed(&[7; 32]);
    let keys = trusted_keys(&governance);
    let policy = authority(&keys, &governance);
    let listing = sample_listing(owner);
    let activation = sample_activation(owner, &governance, &listing);
    let charter = sample_charter(owner, &governance);
    let case = sample_sanction_case(owner, &governance, &listing, &activation, &charter);
    let schedule = sample_fee_schedule(owner, &schedule_key());
    let request = sample_penalty_issue_request(
        owner,
        schedule.clone(),
        charter.clone(),
        case.clone(),
        listing.clone(),
        Some(activation.clone()),
    );
    let body = build_open_market_penalty_artifact(owner, &request, 204, &policy)
        .test_expect("valid issue");
    let penalty = SignedOpenMarketPenalty::sign(
        body,
        &role_signer(AuthorityRole::GovernanceAuthority, &governance),
    )
    .test_expect("valid penalty");

    let empty = DisjointRoleKeys::from_pins([]).test_expect("empty directory");
    let wrong = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, governance.public_key()),
        (AuthorityRole::Subject, schedule_key().public_key()),
        (AuthorityRole::OperatorConfig, listing_key().public_key()),
    ])
    .test_expect("misassigned keys");
    let other = Keypair::from_seed(&[8; 32]);
    macro_rules! check {
        ($verify:ident, $value:ident, $role:ident, $field:ident) => {{
            let role = AuthorityRole::$role;
            assert!($verify(&$value, &policy).is_ok());
            for resolver in [&empty, &wrong] {
                assert!(matches!(
                    $verify(&$value, &authority(resolver, &governance)),
                    Err(AuthorityError::Verification(_, Error::UnresolvedSigner { role: missing })) if missing == role
                ));
            }

            // A valid signature by a different member of the same role must
            // not substitute for the independently configured issuer.
            let foreign = crate::receipt::lineage::SignedExportEnvelope::sign(
                $value.body.clone(), &role_signer(role, &other),
            ).test_expect("other issuer");
            let directory = DisjointRoleKeys::from_pins([(role, other.public_key())]).test_expect("other issuer enrolled");
            assert!(foreign.clone().verify(&directory).is_ok());
            assert!(matches!(
                $verify(&foreign, &authority(&directory, &governance)),
                Err(AuthorityError::UnexpectedSigner(_))
            ));

            let mut altered = $value.clone();
            altered.body.$field.push('x');
            assert!(matches!($verify(&altered, &policy),
                Err(AuthorityError::Verification(_, Error::SignatureRejected))));
        }};
    }
    check!(verify_signed_listing, listing, Subject, listing_id);
    check!(
        verify_signed_activation,
        activation,
        GovernanceAuthority,
        activation_id
    );
    check!(
        verify_signed_charter,
        charter,
        GovernanceAuthority,
        charter_id
    );
    check!(verify_signed_case, case, GovernanceAuthority, case_id);
    check!(
        verify_signed_fee_schedule,
        schedule,
        OperatorConfig,
        fee_schedule_id
    );
    check!(
        verify_signed_penalty,
        penalty,
        GovernanceAuthority,
        penalty_id
    );
    check!(
        verify_signed_prior_penalty,
        penalty,
        GovernanceAuthority,
        penalty_id
    );

    let mut unpinned = authority(&keys, &governance);
    unpinned.prior_penalty = None;
    assert!(matches!(
        verify_signed_prior_penalty(&penalty, &unpinned),
        Err(AuthorityError::UnexpectedSigner(_))
    ));
    let mut mismatched = listing.body;
    mismatched.namespace_ownership.signer = other.public_key().id();
    let mismatched = SignedGenericListing::sign(
        mismatched,
        &role_signer(AuthorityRole::Subject, &listing_key()),
    )
    .test_expect("mismatched owner");
    assert!(matches!(
        verify_signed_listing(&mismatched, &policy),
        Err(AuthorityError::InvalidBody(_))
    ));
    let mut invalid = charter.body;
    invalid.charter_id.clear();
    let invalid = SignedGenericGovernanceCharter::sign(
        invalid,
        &role_signer(AuthorityRole::GovernanceAuthority, &governance),
    )
    .test_expect("signed invalid charter");
    assert!(matches!(
        verify_signed_charter(&invalid, &policy),
        Err(AuthorityError::InvalidBody(_))
    ));
}

#[test]
fn reversal_requires_an_independently_verified_prior_penalty() {
    let owner = "https://registry.chio.example";
    let governance = Keypair::from_seed(&[7; 32]);
    let signer = role_signer(AuthorityRole::GovernanceAuthority, &governance);
    let keys = trusted_keys(&governance);
    let policy = authority(&keys, &governance);
    let listing = sample_listing(owner);
    let activation = sample_activation(owner, &governance, &listing);
    let charter = sample_charter(owner, &governance);
    let case = sample_sanction_case(owner, &governance, &listing, &activation, &charter);
    let mut issue = sample_penalty_issue_request(
        owner,
        sample_fee_schedule(owner, &schedule_key()),
        charter,
        case,
        listing,
        Some(activation),
    );
    let prior =
        build_open_market_penalty_artifact(owner, &issue, 204, &policy).test_expect("sanction");
    let mut appeal = issue.case.body;
    appeal.kind = GenericGovernanceCaseKind::Appeal;
    appeal.appeal_of_case_id = Some(appeal.case_id.clone());
    appeal.case_id.push_str("-appeal");
    issue.case = SignedGenericGovernanceCase::sign(appeal, &signer).test_expect("appeal");
    issue.action = OpenMarketPenaltyAction::ReverseSlash;
    issue.state = OpenMarketPenaltyState::Reversed;
    issue.supersedes_penalty_id = Some(prior.penalty_id.clone());
    let reversal =
        build_open_market_penalty_artifact(owner, &issue, 205, &policy).test_expect("reversal");
    let mut evaluation = OpenMarketPenaltyEvaluationRequest {
        fee_schedule: issue.fee_schedule,
        listing: issue.listing,
        current_publisher: sample_publisher(owner),
        activation: issue.activation,
        charter: issue.charter,
        case: issue.case,
        penalty: SignedOpenMarketPenalty::sign(reversal, &signer).test_expect("sign reversal"),
        prior_penalty: None,
        evaluated_at: Some(205),
    };
    let evaluate = |request: &OpenMarketPenaltyEvaluationRequest| {
        evaluate_open_market_penalty(request, 205, &policy).test_expect("evaluate reversal")
    };
    let missing = evaluate(&evaluation);
    assert_eq!(missing.findings.len(), 1);
    assert_eq!(
        missing.effective_state,
        OpenMarketPenaltyEffectiveState::Clear
    );
    assert!(!missing.blocks_admission);
    assert_eq!(
        missing.findings[0].code,
        OpenMarketFindingCode::PriorPenaltyMissing
    );
    let mut signed = SignedOpenMarketPenalty::sign(prior, &signer).test_expect("sign prior");
    evaluation.prior_penalty = Some(signed.clone());
    let valid = evaluate(&evaluation);
    assert!(valid.findings.is_empty());
    assert_eq!(
        valid.effective_state,
        OpenMarketPenaltyEffectiveState::Reversed
    );
    signed.body.note = Some("altered".to_string());
    evaluation.prior_penalty = Some(signed);
    let invalid = evaluate(&evaluation);
    assert_eq!(invalid.findings.len(), 1);
    assert_eq!(
        invalid.effective_state,
        OpenMarketPenaltyEffectiveState::Clear
    );
    assert!(!invalid.blocks_admission);
    assert_eq!(
        invalid.findings[0].code,
        OpenMarketFindingCode::PriorPenaltyInvalid
    );
}

#[test]
fn penalty_evaluation_keeps_independent_issuer_pins_across_a_reversal() {
    chio_test_support::stack::on_big_stack(|| {
        use crate::crypto::AuthorityRole::{GovernanceAuthority, OperatorConfig, Subject};

        let owner = "https://registry.chio.example";
        let [activation_key, charter_key, case_key, current_key, prior_key, other_schedule] =
            [51, 52, 53, 54, 55, 56].map(|seed| Keypair::from_seed(&[seed; 32]));
        let keys = DisjointRoleKeys::from_pins([
            (Subject, listing_key().public_key()),
            (OperatorConfig, schedule_key().public_key()),
            (OperatorConfig, other_schedule.public_key()),
            (GovernanceAuthority, activation_key.public_key()),
            (GovernanceAuthority, charter_key.public_key()),
            (GovernanceAuthority, case_key.public_key()),
            (GovernanceAuthority, current_key.public_key()),
            (GovernanceAuthority, prior_key.public_key()),
        ])
        .test_expect("distinct market issuers");
        // Derive expected IDs solely from local keys, before constructing the request.
        let policy = OpenMarketAuthority {
            keys: &keys,
            listing: listing_key().public_key().id(),
            activation: activation_key.public_key().id(),
            charter: charter_key.public_key().id(),
            case: case_key.public_key().id(),
            fee_schedule: schedule_key().public_key().id(),
            penalty: current_key.public_key().id(),
            prior_penalty: Some(prior_key.public_key().id()),
        };

        let listing = sample_listing(owner);
        let activation = sample_activation(owner, &case_key, &listing);
        let charter = sample_charter(owner, &case_key);
        let case = sample_sanction_case(owner, &case_key, &listing, &activation, &charter);
        // Preserve the linked body IDs from the shared fixture while signing
        // each statement with its own independently enrolled key.
        let activation = SignedGenericTrustActivation::sign(
            activation.body,
            &role_signer(GovernanceAuthority, &activation_key),
        )
        .test_expect("activation issuer");
        let charter = SignedGenericGovernanceCharter::sign(
            charter.body,
            &role_signer(GovernanceAuthority, &charter_key),
        )
        .test_expect("charter issuer");
        let mut issue = sample_penalty_issue_request(
            owner,
            sample_fee_schedule(owner, &schedule_key()),
            charter,
            case,
            listing,
            Some(activation),
        );
        let prior = build_open_market_penalty_artifact(owner, &issue, 204, &policy)
            .test_expect("prior sanction");
        let mut appeal = issue.case.body;
        appeal.kind = GenericGovernanceCaseKind::Appeal;
        appeal.appeal_of_case_id = Some(appeal.case_id.clone());
        appeal.case_id.push_str("-appeal");
        issue.case =
            SignedGenericGovernanceCase::sign(appeal, &role_signer(GovernanceAuthority, &case_key))
                .test_expect("appeal issuer");
        issue.action = OpenMarketPenaltyAction::ReverseSlash;
        issue.state = OpenMarketPenaltyState::Reversed;
        issue.supersedes_penalty_id = Some(prior.penalty_id.clone());
        let current =
            build_open_market_penalty_artifact(owner, &issue, 205, &policy).test_expect("reversal");
        let request = OpenMarketPenaltyEvaluationRequest {
            fee_schedule: issue.fee_schedule.clone(),
            listing: issue.listing.clone(),
            current_publisher: sample_publisher(owner),
            activation: issue.activation.clone(),
            charter: issue.charter.clone(),
            case: issue.case.clone(),
            penalty: SignedOpenMarketPenalty::sign(
                current,
                &role_signer(GovernanceAuthority, &current_key),
            )
            .test_expect("current issuer"),
            prior_penalty: Some(
                SignedOpenMarketPenalty::sign(prior, &role_signer(GovernanceAuthority, &prior_key))
                    .test_expect("prior issuer"),
            ),
            evaluated_at: Some(205),
        };
        let evaluate = |pins: &OpenMarketAuthority<'_>| {
            evaluate_open_market_penalty(&request, 205, pins).test_expect("evaluate reversal")
        };
        let valid = evaluate(&policy);
        assert!(valid.findings.is_empty());
        assert_eq!(
            valid.effective_state,
            OpenMarketPenaltyEffectiveState::Reversed
        );
        assert!(!valid.blocks_admission);

        // The same directory and signed request stay valid. Change just one
        // expected ID to another enrolled member of the same role each time.
        let reject = |pins: OpenMarketAuthority<'_>, label: &str| {
            let result = evaluate(&pins);
            assert_eq!(result.findings.len(), 1, "{label}");
            let finding = result.findings.first().test_expect("issuer finding");
            assert_eq!(
                finding.code,
                OpenMarketFindingCode::GovernanceCaseAuthorityInvalid
            );
            assert!(finding.message.starts_with(label), "{}", finding.message);
            assert_eq!(
                result.effective_state,
                OpenMarketPenaltyEffectiveState::Clear
            );
            assert!(!result.blocks_admission);
        };
        for (pins, label) in [
            (
                OpenMarketAuthority {
                    activation: policy.charter,
                    ..policy
                },
                "trust activation",
            ),
            (
                OpenMarketAuthority {
                    charter: policy.case,
                    ..policy
                },
                "governance charter",
            ),
            (
                OpenMarketAuthority {
                    case: policy.activation,
                    ..policy
                },
                "governance case",
            ),
            (
                OpenMarketAuthority {
                    fee_schedule: other_schedule.public_key().id(),
                    ..policy
                },
                "fee schedule",
            ),
        ] {
            let error = build_open_market_penalty_artifact(owner, &issue, 205, &pins)
                .test_expect_err("issue must check its own issuer pins");
            assert!(error.starts_with(label), "{error}");
            reject(pins, label);
        }
        reject(
            OpenMarketAuthority {
                penalty: prior_key.public_key().id(),
                ..policy
            },
            "penalty",
        );
        reject(
            OpenMarketAuthority {
                prior_penalty: Some(policy.penalty),
                ..policy
            },
            "prior penalty",
        );
    });
}
