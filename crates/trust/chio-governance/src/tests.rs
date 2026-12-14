use crate::authorization::{
    verify_destructive_authorization, GovernanceReceiptArtifact, GovernanceReceiptCaseKind,
    SignedGovernanceReceipt, GOVERNANCE_RECEIPT_SCHEMA_V1,
};
use crate::error::GovernanceAuthorizationError;
use crate::evaluation::evaluate_generic_governance_case;
use crate::generic::{
    build_generic_governance_case_artifact, build_generic_governance_charter_artifact,
    GenericGovernanceAuthorityScope, GenericGovernanceCaseArtifact,
    GenericGovernanceCaseEvaluationRequest, GenericGovernanceCaseIssueRequest,
    GenericGovernanceCaseKind, GenericGovernanceCaseState, GenericGovernanceCharterArtifact,
    GenericGovernanceCharterIssueRequest, GenericGovernanceEffectiveState,
    GenericGovernanceEvidenceKind, GenericGovernanceEvidenceReference,
    GenericGovernanceFindingCode, SignedGenericGovernanceCase, SignedGenericGovernanceCharter,
    GENERIC_GOVERNANCE_CASE_ARTIFACT_SCHEMA, GENERIC_GOVERNANCE_CHARTER_ARTIFACT_SCHEMA,
};
use crate::lease::{
    verify_capability_lease, CapabilityLeaseActionClass, CapabilityLeaseArtifact,
    SignedCapabilityLease, CAPABILITY_LEASE_SCHEMA_V1,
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
use crate::validation::is_sha256_hex;
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner, Signer,
};
use std::sync::Arc;

use chio_test_support::prelude::*;

fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn pins(signers: &[&RoleSigner]) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins(
        signers
            .iter()
            .map(|key| (key.role(), key.public_key().test_expect("public key"))),
    )
    .test_expect("disjoint pins")
}

fn registry_signers() -> (RoleSigner, RoleSigner, DisjointRoleKeys) {
    let subject = signer(AuthorityRole::Subject);
    let authority = signer(AuthorityRole::GovernanceAuthority);
    let keys = pins(&[&subject, &authority]);
    (subject, authority, keys)
}

fn sample_namespace(owner_id: &str, signing_key: &RoleSigner) -> GenericNamespaceArtifact {
    GenericNamespaceArtifact {
        schema: GENERIC_NAMESPACE_ARTIFACT_SCHEMA.to_string(),
        namespace_id: "namespace-registry-chio-example".to_string(),
        lifecycle_state: GenericNamespaceLifecycleState::Active,
        ownership: GenericNamespaceOwnership {
            namespace: "https://registry.chio.example".to_string(),
            owner_id: owner_id.to_string(),
            owner_name: Some("Registry Operator".to_string()),
            registry_url: "https://registry.chio.example".to_string(),
            signer: signing_key.public_key().test_expect("listing key").id(),
            registered_at: 100,
            transferred_from_owner_id: None,
        },
        boundary: GenericListingBoundary::default(),
    }
}

fn sample_listing(owner_id: &str, signing_key: &RoleSigner) -> GenericListingArtifact {
    GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: "listing-artifact-1".to_string(),
        namespace: "https://registry.chio.example".to_string(),
        namespace_ownership: sample_namespace(owner_id, signing_key).ownership,
        published_at: 110,
        expires_at: Some(1_000),
        status: GenericListingStatus::Active,
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: "tool-server-a".to_string(),
            display_name: Some("Tool Server A".to_string()),
            metadata_url: Some("https://tool.chio.example/metadata".to_string()),
            resolution_url: Some("https://tool.chio.example/mcp".to_string()),
            homepage_url: Some("https://tool.chio.example".to_string()),
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: "artifact-1".to_string(),
            source_artifact_sha256: "deadbeef".to_string(),
        },
        boundary: GenericListingBoundary::default(),
    }
}

fn signed_sample_listing(owner_id: &str, signing_key: &RoleSigner) -> SignedGenericListing {
    SignedGenericListing::sign(sample_listing(owner_id, signing_key), signing_key)
        .test_expect("sign sample listing")
}

fn sample_publisher(
    role: GenericRegistryPublisherRole,
    operator_id: &str,
) -> GenericRegistryPublisher {
    GenericRegistryPublisher {
        role,
        operator_id: operator_id.to_string(),
        operator_name: Some(format!("Operator {operator_id}")),
        registry_url: format!("https://{operator_id}.chio.example"),
        upstream_registry_urls: Vec::new(),
    }
}

fn sample_activation(
    listing: &SignedGenericListing,
    subject: &RoleSigner,
    authority: &RoleSigner,
) -> SignedGenericTrustActivation {
    let side_keys = KeySet::from_untrusted_keys([subject.public_key().test_expect("subject key")])
        .test_expect("side keys");
    let activation = build_generic_trust_activation_artifact(
        &side_keys,
        "origin-a",
        Some("Origin A".to_string()),
        &GenericTrustActivationIssueRequest {
            listing: listing.clone(),
            admission_class: GenericTrustAdmissionClass::Reviewable,
            disposition: GenericTrustActivationDisposition::Approved,
            eligibility: GenericTrustActivationEligibility {
                allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
                allowed_publisher_roles: vec![GenericRegistryPublisherRole::Origin],
                allowed_statuses: vec![GenericListingStatus::Active],
                require_fresh_listing: true,
                require_bond_backing: false,
                required_listing_operator_ids: vec!["origin-a".to_string()],
                policy_reference: Some("policy/open-registry/default".to_string()),
            },
            review_context: GenericTrustActivationReviewContext {
                publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
                freshness: GenericListingReplicaFreshness {
                    state: GenericListingFreshnessState::Fresh,
                    age_secs: 5,
                    max_age_secs: 300,
                    valid_until: 400,
                    generated_at: 100,
                },
            },
            requested_by: "ops@chio.example".to_string(),
            reviewed_by: Some("reviewer@chio.example".to_string()),
            requested_at: Some(120),
            reviewed_at: Some(121),
            expires_at: Some(500),
            note: Some("approved".to_string()),
        },
        121,
    )
    .test_expect("build activation");
    SignedGenericTrustActivation::sign(activation, authority).test_expect("sign activation")
}

#[test]
fn sha256_hex_helper_accepts_exact_uppercase_compatible_digest() {
    assert!(is_sha256_hex(&"a".repeat(64)));
    assert!(is_sha256_hex(&"A".repeat(64)));
    assert!(!is_sha256_hex(&"a".repeat(63)));
    assert!(!is_sha256_hex(&format!("{}g", "a".repeat(63))));
}

#[test]
fn governance_evidence_reference_rejects_invalid_sha256() {
    let reference = GenericGovernanceEvidenceReference {
        kind: GenericGovernanceEvidenceKind::External,
        reference_id: "external-report-1".to_string(),
        uri: None,
        sha256: Some("not-a-digest".to_string()),
    };

    let error = reference
        .validate("evidence")
        .test_expect_err("invalid evidence sha256 rejected");
    assert!(error.contains("evidence.sha256"));
}

fn sample_charter_request() -> GenericGovernanceCharterIssueRequest {
    GenericGovernanceCharterIssueRequest {
        authority_scope: GenericGovernanceAuthorityScope {
            namespace: "https://registry.chio.example".to_string(),
            allowed_listing_operator_ids: vec!["origin-a".to_string()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            policy_reference: Some("policy/governance/default".to_string()),
        },
        allowed_case_kinds: vec![
            GenericGovernanceCaseKind::Dispute,
            GenericGovernanceCaseKind::Freeze,
            GenericGovernanceCaseKind::Sanction,
            GenericGovernanceCaseKind::Appeal,
        ],
        escalation_operator_ids: vec!["network-audit.chio.example".to_string()],
        issued_by: "governance@chio.example".to_string(),
        issued_at: Some(130),
        expires_at: Some(800),
        note: Some("default governance charter".to_string()),
    }
}

fn sample_charter(
    local_operator_id: &str,
    authority: &RoleSigner,
) -> SignedGenericGovernanceCharter {
    SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            local_operator_id,
            Some(format!("Operator {local_operator_id}")),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        authority,
    )
    .test_expect("sign charter")
}

fn sample_case_issue_request(
    charter: SignedGenericGovernanceCharter,
    listing: SignedGenericListing,
    activation: Option<SignedGenericTrustActivation>,
) -> GenericGovernanceCaseIssueRequest {
    let evidence_kind = if activation.is_some() {
        GenericGovernanceEvidenceKind::TrustActivation
    } else {
        GenericGovernanceEvidenceKind::Listing
    };
    let reference_id = activation.as_ref().map_or_else(
        || listing.body.listing_id.clone(),
        |activation| activation.body.activation_id.clone(),
    );
    GenericGovernanceCaseIssueRequest {
        charter,
        listing,
        activation,
        kind: GenericGovernanceCaseKind::Freeze,
        state: GenericGovernanceCaseState::Enforced,
        subject_operator_id: Some("origin-a".to_string()),
        escalated_to_operator_ids: Vec::new(),
        evidence_refs: vec![GenericGovernanceEvidenceReference {
            kind: evidence_kind,
            reference_id,
            uri: None,
            sha256: None,
        }],
        appeal_of_case_id: None,
        supersedes_case_id: None,
        issued_by: "governance@chio.example".to_string(),
        opened_at: Some(140),
        updated_at: Some(140),
        expires_at: Some(500),
        note: Some("freeze".to_string()),
    }
}

#[test]
fn generic_governance_freeze_requires_activation() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &GenericGovernanceCaseIssueRequest {
                charter: charter.clone(),
                listing: listing.clone(),
                activation: None,
                kind: GenericGovernanceCaseKind::Freeze,
                state: GenericGovernanceCaseState::Enforced,
                subject_operator_id: Some("origin-a".to_string()),
                escalated_to_operator_ids: Vec::new(),
                evidence_refs: vec![GenericGovernanceEvidenceReference {
                    kind: GenericGovernanceEvidenceKind::Listing,
                    reference_id: listing.body.listing_id.clone(),
                    uri: None,
                    sha256: None,
                }],
                appeal_of_case_id: None,
                supersedes_case_id: None,
                issued_by: "governance@chio.example".to_string(),
                opened_at: Some(140),
                updated_at: Some(140),
                expires_at: Some(500),
                note: Some("freeze".to_string()),
            },
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: None,
            charter,
            case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");
    assert!(!evaluation.blocks_admission);
    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::MissingActivation
    );
}

#[test]
fn generic_governance_enforced_freeze_blocks_admission() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &GenericGovernanceCaseIssueRequest {
                charter: charter.clone(),
                listing: listing.clone(),
                activation: Some(activation.clone()),
                kind: GenericGovernanceCaseKind::Freeze,
                state: GenericGovernanceCaseState::Enforced,
                subject_operator_id: Some("origin-a".to_string()),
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
                opened_at: Some(140),
                updated_at: Some(140),
                expires_at: Some(500),
                note: Some("freeze".to_string()),
            },
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: Some(activation),
            charter,
            case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");
    assert!(evaluation.findings.is_empty());
    assert!(evaluation.blocks_admission);
    assert_eq!(
        evaluation.effective_state,
        GenericGovernanceEffectiveState::Frozen
    );
}

#[test]
fn generic_governance_case_issue_rejects_non_local_activation_authority() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let mut forged_activation_body = activation.body.clone();
    forged_activation_body.local_operator_id = "remote-b".to_string();
    forged_activation_body.local_operator_name = Some("Remote B".to_string());
    let forged_activation = SignedGenericTrustActivation::sign(forged_activation_body, &authority)
        .test_expect("sign forged activation");
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");

    let error = build_generic_governance_case_artifact(
        "origin-a",
        &GenericGovernanceCaseIssueRequest {
            charter,
            listing,
            activation: Some(forged_activation),
            kind: GenericGovernanceCaseKind::Freeze,
            state: GenericGovernanceCaseState::Enforced,
            subject_operator_id: Some("origin-a".to_string()),
            escalated_to_operator_ids: Vec::new(),
            evidence_refs: vec![GenericGovernanceEvidenceReference {
                kind: GenericGovernanceEvidenceKind::TrustActivation,
                reference_id: activation.body.activation_id,
                uri: None,
                sha256: None,
            }],
            appeal_of_case_id: None,
            supersedes_case_id: None,
            issued_by: "governance@chio.example".to_string(),
            opened_at: Some(140),
            updated_at: Some(140),
            expires_at: Some(500),
            note: Some("freeze".to_string()),
        },
        &keys,
        140,
    )
    .test_expect_err("non-local activation authority rejected");
    assert!(error.contains("issued by the governing operator"));
}

#[test]
fn generic_governance_evaluation_rejects_non_local_activation_authority() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &GenericGovernanceCaseIssueRequest {
                charter: charter.clone(),
                listing: listing.clone(),
                activation: Some(activation.clone()),
                kind: GenericGovernanceCaseKind::Freeze,
                state: GenericGovernanceCaseState::Enforced,
                subject_operator_id: Some("origin-a".to_string()),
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
                opened_at: Some(140),
                updated_at: Some(140),
                expires_at: Some(500),
                note: Some("freeze".to_string()),
            },
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");
    let mut forged_activation_body = activation.body.clone();
    forged_activation_body.local_operator_id = "remote-b".to_string();
    forged_activation_body.local_operator_name = Some("Remote B".to_string());
    let forged_activation = SignedGenericTrustActivation::sign(forged_activation_body, &authority)
        .test_expect("sign forged activation");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: Some(forged_activation),
            charter,
            case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");
    assert!(!evaluation.blocks_admission);
    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::ActivationMismatch
    );
}

#[test]
fn generic_governance_charter_scope_mismatch_fails_closed() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &GenericGovernanceCaseIssueRequest {
                charter: charter.clone(),
                listing: listing.clone(),
                activation: Some(activation.clone()),
                kind: GenericGovernanceCaseKind::Sanction,
                state: GenericGovernanceCaseState::Enforced,
                subject_operator_id: Some("origin-a".to_string()),
                escalated_to_operator_ids: Vec::new(),
                evidence_refs: vec![GenericGovernanceEvidenceReference {
                    kind: GenericGovernanceEvidenceKind::External,
                    reference_id: "incident-1".to_string(),
                    uri: None,
                    sha256: None,
                }],
                appeal_of_case_id: None,
                supersedes_case_id: None,
                issued_by: "governance@chio.example".to_string(),
                opened_at: Some(140),
                updated_at: Some(140),
                expires_at: Some(500),
                note: Some("sanction".to_string()),
            },
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(
                GenericRegistryPublisherRole::Origin,
                "other-origin",
            ),
            activation: Some(activation),
            charter,
            case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");
    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::CharterScopeMismatch
    );
}

#[test]
fn generic_governance_appeal_requires_prior_case() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = SignedGenericGovernanceCharter::sign(
        build_generic_governance_charter_artifact(
            "origin-a",
            Some("Origin A".to_string()),
            &sample_charter_request(),
            130,
        )
        .test_expect("build charter"),
        &authority,
    )
    .test_expect("sign charter");
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &GenericGovernanceCaseIssueRequest {
                charter: charter.clone(),
                listing: listing.clone(),
                activation: Some(activation),
                kind: GenericGovernanceCaseKind::Appeal,
                state: GenericGovernanceCaseState::Open,
                subject_operator_id: Some("origin-a".to_string()),
                escalated_to_operator_ids: Vec::new(),
                evidence_refs: vec![GenericGovernanceEvidenceReference {
                    kind: GenericGovernanceEvidenceKind::External,
                    reference_id: "appeal-1".to_string(),
                    uri: None,
                    sha256: None,
                }],
                appeal_of_case_id: Some("case-missing".to_string()),
                supersedes_case_id: None,
                issued_by: "governance@chio.example".to_string(),
                opened_at: Some(140),
                updated_at: Some(140),
                expires_at: Some(500),
                note: Some("appeal".to_string()),
            },
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: None,
            charter,
            case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");
    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::AppealTargetMissing
    );
}

#[test]
fn generic_governance_authority_scope_rejects_blank_operator_ids() {
    let error = GenericGovernanceAuthorityScope {
        namespace: "https://registry.chio.example".to_string(),
        allowed_listing_operator_ids: vec!["   ".to_string()],
        allowed_actor_kinds: Vec::new(),
        policy_reference: None,
    }
    .validate()
    .test_expect_err("blank operator ids rejected");

    assert!(error.contains("authority_scope.allowed_listing_operator_ids[0]"));
}

#[test]
fn generic_governance_charter_validate_rejects_expired_artifact() {
    let error = GenericGovernanceCharterArtifact {
        schema: GENERIC_GOVERNANCE_CHARTER_ARTIFACT_SCHEMA.to_string(),
        charter_id: "charter-1".to_string(),
        governing_operator_id: "origin-a".to_string(),
        governing_operator_name: Some("Origin A".to_string()),
        authority_scope: GenericGovernanceAuthorityScope {
            namespace: "https://registry.chio.example".to_string(),
            allowed_listing_operator_ids: vec!["origin-a".to_string()],
            allowed_actor_kinds: vec![GenericListingActorKind::ToolServer],
            policy_reference: None,
        },
        allowed_case_kinds: vec![GenericGovernanceCaseKind::Freeze],
        escalation_operator_ids: vec!["network-audit.chio.example".to_string()],
        issued_at: 200,
        expires_at: Some(199),
        issued_by: "governance@chio.example".to_string(),
        note: None,
    }
    .validate()
    .test_expect_err("expired charters rejected");

    assert!(error.contains("expires_at must be greater than issued_at"));
}

#[test]
fn generic_governance_case_validate_requires_escalation_targets() {
    let error = GenericGovernanceCaseArtifact {
        schema: GENERIC_GOVERNANCE_CASE_ARTIFACT_SCHEMA.to_string(),
        case_id: "case-1".to_string(),
        charter_id: "charter-1".to_string(),
        governing_operator_id: "origin-a".to_string(),
        kind: GenericGovernanceCaseKind::Freeze,
        state: GenericGovernanceCaseState::Escalated,
        namespace: "https://registry.chio.example".to_string(),
        listing_id: "listing-1".to_string(),
        activation_id: Some("activation-1".to_string()),
        subject_operator_id: Some("origin-a".to_string()),
        opened_at: 100,
        updated_at: 100,
        expires_at: Some(200),
        escalated_to_operator_ids: Vec::new(),
        evidence_refs: vec![GenericGovernanceEvidenceReference {
            kind: GenericGovernanceEvidenceKind::External,
            reference_id: "incident-1".to_string(),
            uri: None,
            sha256: None,
        }],
        appeal_of_case_id: None,
        supersedes_case_id: None,
        issued_by: "governance@chio.example".to_string(),
        note: None,
    }
    .validate()
    .test_expect_err("escalated cases require operator targets");

    assert!(error.contains("escalated case requires escalated_to_operator_ids"));
}

#[test]
fn generic_governance_case_validate_rejects_appeal_id_on_non_appeal_case() {
    let error = GenericGovernanceCaseArtifact {
        schema: GENERIC_GOVERNANCE_CASE_ARTIFACT_SCHEMA.to_string(),
        case_id: "case-1".to_string(),
        charter_id: "charter-1".to_string(),
        governing_operator_id: "origin-a".to_string(),
        kind: GenericGovernanceCaseKind::Sanction,
        state: GenericGovernanceCaseState::Open,
        namespace: "https://registry.chio.example".to_string(),
        listing_id: "listing-1".to_string(),
        activation_id: None,
        subject_operator_id: Some("origin-a".to_string()),
        opened_at: 100,
        updated_at: 100,
        expires_at: Some(200),
        escalated_to_operator_ids: Vec::new(),
        evidence_refs: vec![GenericGovernanceEvidenceReference {
            kind: GenericGovernanceEvidenceKind::External,
            reference_id: "incident-1".to_string(),
            uri: None,
            sha256: None,
        }],
        appeal_of_case_id: Some("case-0".to_string()),
        supersedes_case_id: None,
        issued_by: "governance@chio.example".to_string(),
        note: None,
    }
    .validate()
    .test_expect_err("appeal target only valid for appeal cases");

    assert!(error.contains("only valid for appeal cases"));
}

#[test]
fn generic_governance_case_issue_request_rejects_invalid_listing_signature() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let charter = sample_charter("origin-a", &authority);
    let mut tampered_listing = listing.clone();
    tampered_listing.body.subject.actor_id = "tool-server-b".to_string();

    let error = sample_case_issue_request(charter, tampered_listing, None)
        .validate(&keys)
        .test_expect_err("tampered listing signature rejected");

    assert!(error.contains("listing signature is invalid"));
}

#[test]
fn generic_governance_case_issue_request_rejects_invalid_activation_signature() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let charter = sample_charter("origin-a", &authority);
    let activation = sample_activation(&listing, &subject, &authority);
    let mut tampered_activation = activation.clone();
    tampered_activation.body.local_operator_id = "remote-b".to_string();

    let error = sample_case_issue_request(charter, listing, Some(tampered_activation))
        .validate(&keys)
        .test_expect_err("tampered activation signature rejected");

    assert!(error.contains("trust activation signature is invalid"));
}

#[test]
fn build_generic_governance_charter_artifact_uses_request_issued_at() {
    let mut request = sample_charter_request();
    request.issued_at = Some(777);

    let charter = build_generic_governance_charter_artifact(
        "origin-a",
        Some("Origin A".to_string()),
        &request,
        130,
    )
    .test_expect("build charter");

    assert_eq!(charter.issued_at, 777);
    assert_eq!(charter.governing_operator_id, "origin-a");
    assert!(charter.charter_id.starts_with("charter-"));
}

#[test]
fn generic_governance_evaluation_rejects_invalid_case_signature() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = sample_charter("origin-a", &authority);
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact(
            "origin-a",
            &sample_case_issue_request(charter.clone(), listing.clone(), Some(activation.clone())),
            &keys,
            140,
        )
        .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");
    let mut tampered_case = case.clone();
    tampered_case.body.note = Some("tampered".to_string());

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: Some(activation),
            charter,
            case: tampered_case,
            prior_case: None,
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");

    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::CaseUnverifiable
    );
}

#[test]
fn generic_governance_supersession_target_mismatch_fails_closed() {
    let (subject, authority, keys) = registry_signers();
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let charter = sample_charter("origin-a", &authority);
    let mut case_request =
        sample_case_issue_request(charter.clone(), listing.clone(), Some(activation.clone()));
    case_request.kind = GenericGovernanceCaseKind::Sanction;
    case_request.supersedes_case_id = Some("prior-case-1".to_string());
    case_request.evidence_refs[0].kind = GenericGovernanceEvidenceKind::External;
    case_request.evidence_refs[0].reference_id = "incident-1".to_string();
    let case = SignedGenericGovernanceCase::sign(
        build_generic_governance_case_artifact("origin-a", &case_request, &keys, 140)
            .test_expect("build case"),
        &authority,
    )
    .test_expect("sign case");
    let prior_case = SignedGenericGovernanceCase::sign(
        GenericGovernanceCaseArtifact {
            schema: GENERIC_GOVERNANCE_CASE_ARTIFACT_SCHEMA.to_string(),
            case_id: "prior-case-1".to_string(),
            charter_id: charter.body.charter_id.clone(),
            governing_operator_id: "origin-a".to_string(),
            kind: GenericGovernanceCaseKind::Freeze,
            state: GenericGovernanceCaseState::Resolved,
            namespace: "https://registry.chio.example".to_string(),
            listing_id: "different-listing".to_string(),
            activation_id: Some(activation.body.activation_id.clone()),
            subject_operator_id: Some("origin-a".to_string()),
            opened_at: 120,
            updated_at: 121,
            expires_at: Some(500),
            escalated_to_operator_ids: Vec::new(),
            evidence_refs: vec![GenericGovernanceEvidenceReference {
                kind: GenericGovernanceEvidenceKind::External,
                reference_id: "prior-incident".to_string(),
                uri: None,
                sha256: None,
            }],
            appeal_of_case_id: None,
            supersedes_case_id: None,
            issued_by: "governance@chio.example".to_string(),
            note: None,
        },
        &authority,
    )
    .test_expect("sign prior case");

    let evaluation = evaluate_generic_governance_case(
        &GenericGovernanceCaseEvaluationRequest {
            listing,
            current_publisher: sample_publisher(GenericRegistryPublisherRole::Origin, "origin-a"),
            activation: Some(activation),
            charter,
            case,
            prior_case: Some(prior_case),
            evaluated_at: Some(150),
        },
        &keys,
        150,
    )
    .test_expect("evaluate governance");

    assert_eq!(
        evaluation.findings[0].code,
        GenericGovernanceFindingCode::SupersessionTargetInvalid
    );
}

#[test]
fn capability_lease_validates_signature_lifetime_and_scope() {
    let issuer = signer(AuthorityRole::Capability);
    let keys = pins(&[&issuer]);
    let lease = sample_lease();
    let signed = SignedCapabilityLease::sign(lease, &issuer).test_expect("sign lease");

    assert!(matches!(
        verify_capability_lease(&signed, &keys, &"a".repeat(64), 999),
        Err(GovernanceAuthorizationError::LeaseNotYetValid(_))
    ));
    assert!(verify_capability_lease(&signed, &keys, &"a".repeat(64), 1_500).is_ok());
    assert!(matches!(
        verify_capability_lease(&signed, &keys, &"a".repeat(64), 2_000),
        Err(GovernanceAuthorizationError::LeaseExpiredOrUnknown(_))
    ));
}

#[test]
fn lease_with_another_scope_digest_is_refused() {
    let issuer = signer(AuthorityRole::Capability);
    let keys = pins(&[&issuer]);
    let signed = SignedCapabilityLease::sign(sample_lease(), &issuer).test_expect("sign lease");
    assert!(matches!(
        verify_capability_lease(&signed, &keys, "", 1_500),
        Err(GovernanceAuthorizationError::InvalidArtifact(_))
    ));
    assert!(matches!(
        verify_capability_lease(&signed, &keys, &"b".repeat(64), 1_500),
        Err(GovernanceAuthorizationError::ScopeDigestMismatch)
    ));
}

#[test]
fn destructive_authorization_for_another_lease_workflow_or_step_is_refused() {
    let issuer = signer(AuthorityRole::GovernanceAuthority);
    let keys = pins(&[&issuer]);
    let receipt = sample_receipt();
    let signed =
        SignedGovernanceReceipt::sign(receipt, &issuer).test_expect("sign governance receipt");

    assert!(verify_destructive_authorization(
        &signed,
        &keys,
        "lease:buyer:refund:001",
        "wf-chio-refund-001",
        &"c".repeat(64),
        1_500,
    )
    .is_ok());
    assert!(matches!(
        verify_destructive_authorization(
            &signed,
            &keys,
            "lease:buyer:refund:001",
            "wf-chio-refund-001",
            &"c".repeat(64),
            1_099,
        ),
        Err(GovernanceAuthorizationError::GovernanceReceiptNotYetValid(
            _
        ))
    ));
    assert_eq!(
        verify_destructive_authorization(
            &signed,
            &keys,
            "lease-other",
            "wf-chio-refund-001",
            &"c".repeat(64),
            1_500
        ),
        Err(GovernanceAuthorizationError::LeaseMismatch)
    );
    assert_eq!(
        verify_destructive_authorization(
            &signed,
            &keys,
            "lease:buyer:refund:001",
            "wf-chio-refund-001",
            &"d".repeat(64),
            1_500
        ),
        Err(GovernanceAuthorizationError::StepHashMismatch)
    );
    assert!(matches!(
        verify_destructive_authorization(
            &signed,
            &keys,
            "lease:buyer:refund:001",
            "wf-chio-refund-001",
            &"c".repeat(64),
            1_900
        ),
        Err(GovernanceAuthorizationError::LeaseExpiredOrUnknown(_))
    ));
    assert!(matches!(
        verify_destructive_authorization(
            &signed,
            &keys,
            "lease:buyer:refund:001",
            "wf-other",
            &"c".repeat(64),
            1_500,
        ),
        Err(GovernanceAuthorizationError::WorkflowMismatch)
    ));
}

fn sample_lease() -> CapabilityLeaseArtifact {
    CapabilityLeaseArtifact {
        schema: CAPABILITY_LEASE_SCHEMA_V1.to_string(),
        lease_id: "lease:buyer:refund:001".to_string(),
        issuer: "did:chio:buyer".to_string(),
        subject: "did:chio:vendor-payments".to_string(),
        scope_digest: "a".repeat(64),
        action_class: CapabilityLeaseActionClass::NarrowDestructive,
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 2_000,
    }
}

fn sample_receipt() -> GovernanceReceiptArtifact {
    GovernanceReceiptArtifact {
        schema: GOVERNANCE_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: "gov:buyer:refund:001".to_string(),
        authorizing_kernel: "did:chio:buyer".to_string(),
        case_kind: GovernanceReceiptCaseKind::DestructiveAuthorization,
        authorized_lease_id: "lease:buyer:refund:001".to_string(),
        workflow_id: "wf-chio-refund-001".to_string(),
        step_sha256: "c".repeat(64),
        issued_at_unix_ms: 1_100,
        expires_at_unix_ms: 1_900,
    }
}

fn check_receipt(
    receipt: &SignedGovernanceReceipt,
    keys: &DisjointRoleKeys,
) -> Result<(), GovernanceAuthorizationError> {
    verify_destructive_authorization(
        receipt,
        keys,
        "lease:buyer:refund:001",
        "wf-chio-refund-001",
        &"c".repeat(64),
        1_500,
    )
}

fn wrong_role(key: &RoleSigner, role: AuthorityRole) -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([(role, key.public_key().test_expect("key"))])
        .test_expect("wrong role")
}

#[test]
fn governance_receipt_signed_by_a_capability_key_is_refused() {
    let capability = signer(AuthorityRole::Capability);
    assert!(SignedGovernanceReceipt::sign(sample_receipt(), &capability).is_err());
    let authority = signer(AuthorityRole::GovernanceAuthority);
    let receipt =
        SignedGovernanceReceipt::sign(sample_receipt(), &authority).test_expect("receipt");
    assert_eq!(
        check_receipt(&receipt, &wrong_role(&authority, AuthorityRole::Capability)),
        Err(GovernanceAuthorizationError::UnresolvedSigner {
            role: AuthorityRole::GovernanceAuthority
        })
    );
}

#[test]
fn capability_lease_signed_by_a_governance_key_is_refused() {
    let authority = signer(AuthorityRole::GovernanceAuthority);
    assert!(SignedCapabilityLease::sign(sample_lease(), &authority).is_err());
    let capability = signer(AuthorityRole::Capability);
    let lease = SignedCapabilityLease::sign(sample_lease(), &capability).test_expect("lease");
    for keys in [
        wrong_role(&capability, AuthorityRole::GovernanceAuthority),
        pins(&[]),
    ] {
        assert_eq!(
            verify_capability_lease(&lease, &keys, &"a".repeat(64), 1_500),
            Err(GovernanceAuthorizationError::UnresolvedSigner {
                role: AuthorityRole::Capability
            })
        );
    }
}

#[test]
fn governance_receipt_signed_by_an_unpinned_key_is_refused() {
    let authority = signer(AuthorityRole::GovernanceAuthority);
    let receipt =
        SignedGovernanceReceipt::sign(sample_receipt(), &authority).test_expect("receipt");
    assert_eq!(
        check_receipt(&receipt, &pins(&[])),
        Err(GovernanceAuthorizationError::UnresolvedSigner {
            role: AuthorityRole::GovernanceAuthority
        })
    );
}

#[test]
fn envelope_naming_a_pinned_key_id_but_signed_by_another_key_is_refused() {
    let authority = signer(AuthorityRole::GovernanceAuthority);
    let other = signer(AuthorityRole::GovernanceAuthority);
    let mut receipt =
        SignedGovernanceReceipt::sign(sample_receipt(), &other).test_expect("receipt");
    receipt.signer = authority.public_key().test_expect("key").id();
    assert_eq!(
        check_receipt(&receipt, &pins(&[&authority])),
        Err(GovernanceAuthorizationError::InvalidSignature)
    );
}

#[test]
fn charter_or_case_signed_by_a_capability_key_is_refused() {
    use crate::generic::{verify_signed_case, verify_signed_charter};
    let (subject, authority, keys) = registry_signers();
    let capability = signer(AuthorityRole::Capability);
    let charter = sample_charter("origin-a", &authority);
    let listing = signed_sample_listing("origin-a", &subject);
    let activation = sample_activation(&listing, &subject, &authority);
    let request = sample_case_issue_request(charter.clone(), listing, Some(activation));
    let body = build_generic_governance_case_artifact("origin-a", &request, &keys, 140)
        .test_expect("case");
    assert!(SignedGenericGovernanceCharter::sign(charter.body.clone(), &capability).is_err());
    assert!(SignedGenericGovernanceCase::sign(body.clone(), &capability).is_err());
    let case = SignedGenericGovernanceCase::sign(body, &authority).test_expect("signed case");
    for resolver in [wrong_role(&authority, AuthorityRole::Capability), pins(&[])] {
        assert!(verify_signed_charter(&charter, &resolver).is_err());
        assert!(verify_signed_case(&case, &resolver).is_err());
    }
    assert!(request.validate(&pins(&[&authority])).is_err());
    assert!(request.validate(&pins(&[&subject])).is_err());
}

#[test]
fn two_signings_of_one_governance_receipt_both_verify() {
    let authority = signer(AuthorityRole::GovernanceAuthority);
    let keys = pins(&[&authority]);
    let body = sample_receipt();
    for _ in 0..2 {
        let receipt =
            SignedGovernanceReceipt::sign(body.clone(), &authority).test_expect("receipt");
        assert!(check_receipt(&receipt, &keys).is_ok());
    }
}
