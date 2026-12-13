use crate::artifacts::*;
use crate::capability::scope::MonetaryAmount;
use crate::error::*;
use crate::listing::{
    GenericListingActorKind, GenericListingFreshnessState, GenericListingReplicaFreshness,
    GenericRegistryPublisher, GenericRegistryPublisherRole, GenericTrustAdmissionClass,
};
use crate::open_admission::*;
use crate::open_market::fee_schedule::OpenMarketBondClass;
use crate::qualification::*;
use crate::quorum::*;
use crate::reputation::*;
use crate::validation::*;

fn hex(seed: char) -> String {
    std::iter::repeat_n(seed, 64).collect()
}

#[test]
fn hex_digest_helper_preserves_exact_uppercase_compatible_digest_contract() {
    assert!(is_hex_digest_64(&"a".repeat(64)));
    assert!(is_hex_digest_64(&"A".repeat(64)));
    assert!(!is_hex_digest_64(&"a".repeat(63)));
    assert!(!is_hex_digest_64(&format!("{}g", "a".repeat(63))));
}

#[test]
fn hex_digest_validation_rejects_padded_digest() {
    let padded = format!(" {} ", hex('a'));
    assert!(matches!(
        validate_hex_digest(&padded, "digest"),
        Err(FederationContractError::InvalidReference(_))
    ));
}

fn sample_reference(
    kind: FederationArtifactKind,
    schema: &str,
    artifact_id: &str,
    operator_id: &str,
    seed: char,
) -> FederationArtifactReference {
    FederationArtifactReference {
        kind,
        schema: schema.to_string(),
        artifact_id: artifact_id.to_string(),
        operator_id: operator_id.to_string(),
        sha256: hex(seed),
        uri: Some(format!(
            "https://{operator_id}.chio.example/artifacts/{artifact_id}"
        )),
    }
}

fn sample_scope() -> FederationTrustScope {
    FederationTrustScope {
        namespace: "registry.chio.example/liability".to_string(),
        subject_operator_id: "origin-operator".to_string(),
        allowed_actor_kinds: vec![GenericListingActorKind::LiabilityProvider],
        allowed_admission_classes: vec![
            GenericTrustAdmissionClass::Reviewable,
            GenericTrustAdmissionClass::BondBacked,
        ],
        policy_reference: Some("policy/federation/default".to_string()),
    }
}

fn sample_delegation() -> FederationDelegationControl {
    FederationDelegationControl {
        delegator_operator_id: "origin-operator".to_string(),
        delegate_operator_id: "consumer-operator".to_string(),
        max_hops: 2,
        attenuation_required: true,
        visibility_only_until_local_activation: true,
    }
}

fn sample_open_admission_policy() -> FederatedOpenAdmissionPolicyArtifact {
    FederatedOpenAdmissionPolicyArtifact {
        schema: CHIO_FEDERATION_OPEN_ADMISSION_POLICY_SCHEMA.to_string(),
        policy_id: "foap-1".to_string(),
        issued_at: 1_743_552_120,
        namespace: "registry.chio.example/liability".to_string(),
        governing_operator_id: "origin-operator".to_string(),
        allowed_admission_classes: vec![
            GenericTrustAdmissionClass::PublicUntrusted,
            GenericTrustAdmissionClass::Reviewable,
            GenericTrustAdmissionClass::BondBacked,
        ],
        stake_requirements: vec![FederatedStakeRequirement {
            admission_class: GenericTrustAdmissionClass::BondBacked,
            required_bond_class: Some(OpenMarketBondClass::Listing),
            minimum_bond_amount: Some(MonetaryAmount {
                units: 10_000,
                currency: "USD".to_string(),
            }),
            slashable: true,
            governance_case_required: false,
        }],
        governing_charter_ref: sample_reference(
            FederationArtifactKind::GovernanceCharter,
            "chio.registry.governance-charter.v1",
            "charter-1",
            "origin-operator",
            '2',
        ),
        fee_schedule_ref: sample_reference(
            FederationArtifactKind::OpenMarketFeeSchedule,
            "chio.registry.market-fee-schedule.v1",
            "fee-schedule-1",
            "origin-operator",
            '3',
        ),
        explicit_local_review_required: true,
        visibility_only_without_activation: true,
        note: Some(
            concat!(
                "Allows public visibility, but runtime trust still requires explicit local review ",
                "or bond-backed admission."
            )
            .to_string(),
        ),
    }
}

fn sample_summary() -> FederatedReputationInputReference {
    FederatedReputationInputReference {
        kind: FederatedReputationInputKind::ReputationSummary,
        artifact_ref: sample_reference(
            FederationArtifactKind::PortableReputationSummary,
            "chio.portable-reputation-summary.v1",
            "summary-origin-1",
            "origin-operator",
            '4',
        ),
        subject_key: "subject-1".to_string(),
        issuer_operator_id: "origin-operator".to_string(),
        issuer_independence_group_id: Some("operator-group-origin".to_string()),
        weight_bps: 3_000,
        blocking: false,
        published_at: 1_743_552_000,
        expires_at: Some(1_743_638_400),
        note: Some("Origin-issued portable reputation summary.".to_string()),
    }
}

fn sample_negative_event() -> FederatedReputationInputReference {
    FederatedReputationInputReference {
        kind: FederatedReputationInputKind::NegativeEvent,
        artifact_ref: sample_reference(
            FederationArtifactKind::PortableNegativeEvent,
            "chio.portable-negative-event.v1",
            "negative-indexer-a-1",
            "indexer-operator-a",
            '6',
        ),
        subject_key: "subject-1".to_string(),
        issuer_operator_id: "indexer-operator-a".to_string(),
        issuer_independence_group_id: Some("operator-group-indexer".to_string()),
        weight_bps: 2_000,
        blocking: true,
        published_at: 1_743_552_020,
        expires_at: Some(1_743_595_200),
        note: Some("Indexers contribute corroborated negative-event evidence.".to_string()),
    }
}

fn sample_conflict() -> FederationConflictEvidence {
    FederationConflictEvidence {
        divergence_key: "listing-liability-provider-1:hash-mismatch".to_string(),
        publisher_operator_ids: vec![
            "origin-operator".to_string(),
            "mirror-operator-a".to_string(),
        ],
        reason: "origin and mirror observed different listing bodies".to_string(),
    }
}

#[test]
fn open_admission_policy_requires_bond_requirement() {
    let mut policy = sample_open_admission_policy();
    policy.stake_requirements.clear();
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));
}

#[test]
fn reference_artifacts_parse_and_validate() -> Result<(), Box<dyn std::error::Error>> {
    let admission: FederatedOpenAdmissionPolicyArtifact = serde_json::from_str(include_str!(
        "../../../../docs/standards/CHIO_FEDERATION_OPEN_ADMISSION_POLICY_EXAMPLE.json"
    ))?;
    validate_federated_open_admission_policy(&admission)?;
    Ok(())
}

#[test]
fn open_admission_policy_requires_federation_identity() -> Result<(), Box<dyn std::error::Error>> {
    use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
    use std::sync::Arc;

    let policy = sample_open_admission_policy();
    validate_federated_open_admission_policy(&policy)?;
    let identity = Arc::new(Keypair::generate());
    let public = identity.public_key();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::FederationIdentity, public.clone())])?;
    let signer = RoleSigner::new(AuthorityRole::FederationIdentity, identity);
    let signed = SignedFederatedOpenAdmissionPolicy::sign(policy.clone(), &signer)?;
    let verified = signed.clone().verify(&keys)?;
    assert_eq!(verified.body(), &policy);
    assert_eq!(verified.signer(), &public.id());

    let mut changed = signed.clone();
    changed.body.governing_operator_id = "another-operator".to_owned();
    validate_federated_open_admission_policy(&changed.body)?;
    assert!(changed.verify(&keys).is_err());

    let other_identity = DisjointRoleKeys::from_pins([(
        AuthorityRole::FederationIdentity,
        Keypair::generate().public_key(),
    )])?;
    assert!(matches!(
        signed.clone().verify(&other_identity),
        Err(chio_core_types::Error::UnresolvedSigner {
            role: AuthorityRole::FederationIdentity
        })
    ));
    let other_role = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, public)])?;
    assert!(matches!(
        signed.verify(&other_role),
        Err(chio_core_types::Error::UnresolvedSigner {
            role: AuthorityRole::FederationIdentity
        })
    ));
    let subject = RoleSigner::new(AuthorityRole::Subject, Arc::new(Keypair::generate()));
    assert!(matches!(
        SignedFederatedOpenAdmissionPolicy::sign(policy, &subject),
        Err(chio_core_types::Error::RoleRefusedSchema {
            role: AuthorityRole::Subject
        })
    ));
    Ok(())
}

#[test]
fn local_import_and_delegation_require_explicit_activation() {
    assert!(sample_scope().validate().is_ok());
    assert!(sample_delegation().validate().is_ok());
    assert!(FederationImportControl::default().validate().is_ok());
    let import = FederationImportControl {
        explicit_local_activation_required: false,
        ..Default::default()
    };
    assert!(matches!(
        import.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));
}

#[test]
fn federation_helper_validators_reject_invalid_boundary_inputs() {
    let mut reference = sample_reference(
        FederationArtifactKind::Listing,
        "chio.registry.listing.v1",
        "listing-1",
        "origin-operator",
        'a',
    );
    reference.sha256 = "deadbeef".to_string();
    assert!(matches!(
        validate_federation_artifact_reference(&reference, "reference"),
        Err(FederationContractError::InvalidReference(_))
    ));

    let mut scope = sample_scope();
    scope.allowed_actor_kinds.clear();
    assert!(matches!(
        scope.validate(),
        Err(FederationContractError::MissingField(_))
    ));

    let mut scope = sample_scope();
    scope.allowed_admission_classes.clear();
    assert!(matches!(
        scope.validate(),
        Err(FederationContractError::MissingField(_))
    ));

    let mut scope = sample_scope();
    scope.policy_reference = Some("   ".to_string());
    assert!(matches!(
        scope.validate(),
        Err(FederationContractError::MissingField(_))
    ));

    let mut control = sample_delegation();
    control.delegate_operator_id = control.delegator_operator_id.clone();
    assert!(matches!(
        control.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let mut control = sample_delegation();
    control.max_hops = 0;
    assert!(matches!(
        control.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let mut control = sample_delegation();
    control.attenuation_required = false;
    assert!(matches!(
        control.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let mut control = sample_delegation();
    control.visibility_only_until_local_activation = false;
    assert!(matches!(
        control.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let import = FederationImportControl {
        manual_review_required: false,
        ..Default::default()
    };
    assert!(matches!(
        import.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let import = FederationImportControl {
        reject_stale_inputs: false,
        ..Default::default()
    };
    assert!(matches!(
        import.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let import = FederationImportControl {
        allow_visibility_without_runtime_trust: false,
        ..Default::default()
    };
    assert!(matches!(
        import.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let import = FederationImportControl {
        prohibit_ambient_runtime_admission: false,
        ..Default::default()
    };
    assert!(matches!(
        import.validate(),
        Err(FederationContractError::InvalidExchange(_))
    ));

    let anti_eclipse = FederationAntiEclipsePolicy {
        minimum_distinct_operators: 0,
        ..Default::default()
    };
    assert!(matches!(
        anti_eclipse.validate(),
        Err(FederationContractError::InvalidQuorum(_))
    ));

    assert!(matches!(
        validate_positive_money(
            &MonetaryAmount {
                units: 0,
                currency: "USD".to_string(),
            },
            "bond"
        ),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    assert!(matches!(
        validate_positive_money(
            &MonetaryAmount {
                units: 10,
                currency: "US".to_string(),
            },
            "bond"
        ),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    assert!(matches!(
        validate_hex_digest("", "digest"),
        Err(FederationContractError::MissingField(_))
    ));

    assert!(matches!(
        validate_hex_digest("xyz", "digest"),
        Err(FederationContractError::InvalidReference(_))
    ));

    assert!(matches!(
        ensure_unique_strings(&["origin".to_string(), "origin".to_string()], "operators"),
        Err(FederationContractError::DuplicateValue(_))
    ));

    assert!(matches!(
        ensure_unique_copy_values(
            &[
                GenericTrustAdmissionClass::Reviewable,
                GenericTrustAdmissionClass::Reviewable,
            ],
            "classes"
        ),
        Err(FederationContractError::DuplicateValue(_))
    ));
}

fn sample_observations() -> Vec<FederationPublisherObservation> {
    vec![
        FederationPublisherObservation {
            publisher: GenericRegistryPublisher {
                role: GenericRegistryPublisherRole::Origin,
                operator_id: "origin-operator".to_string(),
                operator_name: Some("Origin Operator".to_string()),
                registry_url: "https://origin.chio.example/registry".to_string(),
                upstream_registry_urls: vec![],
            },
            report_ref: sample_reference(
                FederationArtifactKind::ListingReport,
                "chio.registry.listing-report.v1",
                "report-origin-1",
                "origin-operator",
                'd',
            ),
            observed_listing_sha256: hex('1'),
            freshness: GenericListingReplicaFreshness {
                state: GenericListingFreshnessState::Fresh,
                age_secs: 30,
                max_age_secs: 300,
                valid_until: 1_743_552_360,
                generated_at: 1_743_552_030,
            },
            observed_at: 1_743_552_030,
            upstream_hop_count: 0,
        },
        FederationPublisherObservation {
            publisher: GenericRegistryPublisher {
                role: GenericRegistryPublisherRole::Mirror,
                operator_id: "mirror-operator-a".to_string(),
                operator_name: Some("Mirror Operator A".to_string()),
                registry_url: "https://mirror-a.chio.example/registry".to_string(),
                upstream_registry_urls: vec!["https://origin.chio.example/registry".to_string()],
            },
            report_ref: sample_reference(
                FederationArtifactKind::ListingReport,
                "chio.registry.listing-report.v1",
                "report-mirror-a-1",
                "mirror-operator-a",
                'e',
            ),
            observed_listing_sha256: hex('1'),
            freshness: GenericListingReplicaFreshness {
                state: GenericListingFreshnessState::Fresh,
                age_secs: 40,
                max_age_secs: 300,
                valid_until: 1_743_552_360,
                generated_at: 1_743_552_020,
            },
            observed_at: 1_743_552_020,
            upstream_hop_count: 1,
        },
        FederationPublisherObservation {
            publisher: GenericRegistryPublisher {
                role: GenericRegistryPublisherRole::Indexer,
                operator_id: "indexer-operator-a".to_string(),
                operator_name: Some("Indexer Operator A".to_string()),
                registry_url: "https://indexer-a.chio.example/registry".to_string(),
                upstream_registry_urls: vec!["https://origin.chio.example/registry".to_string()],
            },
            report_ref: sample_reference(
                FederationArtifactKind::ListingReport,
                "chio.registry.listing-report.v1",
                "report-indexer-a-1",
                "indexer-operator-a",
                'f',
            ),
            observed_listing_sha256: hex('1'),
            freshness: GenericListingReplicaFreshness {
                state: GenericListingFreshnessState::Fresh,
                age_secs: 45,
                max_age_secs: 300,
                valid_until: 1_743_552_360,
                generated_at: 1_743_552_015,
            },
            observed_at: 1_743_552_015,
            upstream_hop_count: 1,
        },
    ]
}

#[test]
fn publisher_observations_require_origin_and_indexer() {
    let policy = FederationAntiEclipsePolicy::default();
    let mut observations = sample_observations();
    assert!(policy
        .validate_observations("origin-operator", &observations)
        .is_ok());
    observations.retain(|entry| entry.publisher.role != GenericRegistryPublisherRole::Origin);
    assert!(matches!(
        policy.validate_observations("origin-operator", &observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
    let mut observations = sample_observations();
    observations.retain(|entry| entry.publisher.role != GenericRegistryPublisherRole::Indexer);
    assert!(matches!(
        policy.validate_observations("origin-operator", &observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
}

#[test]
fn publisher_observations_reject_invalid_references_and_policy_violations() {
    let policy = FederationAntiEclipsePolicy::default();
    let check = |observations: &[FederationPublisherObservation]| {
        policy.validate_observations("origin-operator", observations)
    };
    assert!(matches!(
        check(&[]),
        Err(FederationContractError::MissingField(_))
    ));
    let mut observations = sample_observations();
    observations[0].report_ref.kind = FederationArtifactKind::Listing;
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
    let mut observations = sample_observations();
    observations[0].report_ref.operator_id = "other".to_owned();
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
    let mut observations = sample_observations();
    observations[0].observed_listing_sha256 = "bad-digest".to_owned();
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::InvalidReference(_))
    ));
    let mut observations = sample_observations();
    observations[0].freshness.max_age_secs = 0;
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
    let mut observations = sample_observations();
    observations[1].upstream_hop_count = 2;
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::InvalidQuorum(_))
    ));
    let mut observations = sample_observations();
    observations.push(observations[0].clone());
    assert!(matches!(
        check(&observations),
        Err(FederationContractError::DuplicateValue(_))
    ));
    let restrictive = FederationAntiEclipsePolicy {
        minimum_distinct_operators: 4,
        ..Default::default()
    };
    assert!(matches!(
        restrictive.validate_observations("origin-operator", &sample_observations()),
        Err(FederationContractError::InvalidQuorum(_))
    ));
}

#[test]
fn conflict_evidence_rejects_duplicate_publishers_and_empty_reason() {
    let mut conflict = sample_conflict();
    assert!(conflict.validate().is_ok());
    conflict
        .publisher_operator_ids
        .push("origin-operator".to_owned());
    assert!(matches!(
        conflict.validate(),
        Err(FederationContractError::DuplicateValue(_))
    ));
    let mut conflict = sample_conflict();
    conflict.reason.clear();
    assert!(matches!(
        conflict.validate(),
        Err(FederationContractError::MissingField(_))
    ));
}

#[test]
fn open_admission_policy_and_stake_rules_reject_invalid_configurations() {
    let mut policy = sample_open_admission_policy();
    policy.schema = "chio.federation-open-admission-policy.v0".to_string();
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::UnsupportedSchema(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.allowed_admission_classes.clear();
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::MissingField(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy
        .allowed_admission_classes
        .push(GenericTrustAdmissionClass::Reviewable);
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::DuplicateValue(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.governing_charter_ref.kind = FederationArtifactKind::Listing;
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.fee_schedule_ref.kind = FederationArtifactKind::GovernanceCharter;
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.explicit_local_review_required = false;
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.visibility_only_without_activation = false;
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut policy = sample_open_admission_policy();
    policy.stake_requirements[0].admission_class = GenericTrustAdmissionClass::RoleGated;
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut policy = sample_open_admission_policy();
    let duplicate = policy.stake_requirements[0].clone();
    policy.stake_requirements.push(duplicate);
    assert!(matches!(
        validate_federated_open_admission_policy(&policy),
        Err(FederationContractError::DuplicateValue(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.minimum_bond_amount = None;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.required_bond_class = None;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.slashable = false;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.minimum_bond_amount = Some(MonetaryAmount {
        units: 0,
        currency: "USD".to_string(),
    });
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.minimum_bond_amount = Some(MonetaryAmount {
        units: 10,
        currency: "US".to_string(),
    });
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.admission_class = GenericTrustAdmissionClass::PublicUntrusted;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.admission_class = GenericTrustAdmissionClass::RoleGated;
    requirement.required_bond_class = None;
    requirement.minimum_bond_amount = None;
    requirement.governance_case_required = false;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));

    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.admission_class = GenericTrustAdmissionClass::RoleGated;
    requirement.governance_case_required = true;
    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(_))
    ));
}

#[test]
fn federated_stake_requirement_rejects_lowercase_bond_currency() {
    let mut requirement = sample_open_admission_policy().stake_requirements[0].clone();
    requirement.minimum_bond_amount = Some(MonetaryAmount {
        units: 10,
        currency: "usd".to_string(),
    });

    assert!(matches!(
        validate_stake_requirement(&requirement),
        Err(FederationContractError::InvalidAdmission(message))
            if message.contains("currency")
    ));
}

#[test]
fn reputation_input_and_sybil_helpers_reject_invalid_values() {
    let generated_at = 1_743_552_180;
    let subject = "subject-1";
    assert!(sample_summary().validate(generated_at, subject).is_ok());
    assert!(sample_negative_event()
        .validate(generated_at, subject)
        .is_ok());
    assert!(FederatedSybilControl::default().validate().is_ok());

    let mut input = sample_summary();
    input.subject_key = "someone-else".to_string();
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.weight_bps = 0;
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.published_at = generated_at + 1;
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.expires_at = Some(input.published_at);
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.expires_at = Some(generated_at);
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.issuer_independence_group_id = Some("   ".to_string());
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::MissingField(_))
    ));

    let mut input = sample_summary();
    input.blocking = true;
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_summary();
    input.artifact_ref.kind = FederationArtifactKind::PortableNegativeEvent;
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let mut input = sample_negative_event();
    input.artifact_ref.kind = FederationArtifactKind::PortableReputationSummary;
    assert!(matches!(
        input.validate(generated_at, subject),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let sybil = FederatedSybilControl {
        minimum_independent_issuers: 0,
        ..Default::default()
    };
    assert!(matches!(
        sybil.validate(),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let sybil = FederatedSybilControl {
        maximum_inputs_per_issuer: 0,
        ..Default::default()
    };
    assert!(matches!(
        sybil.validate(),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let sybil = FederatedSybilControl {
        oracle_cap_bps: 10_001,
        ..Default::default()
    };
    assert!(matches!(
        sybil.validate(),
        Err(FederationContractError::InvalidClearing(_))
    ));

    let sybil = FederatedSybilControl {
        local_weighting_required: false,
        ..Default::default()
    };
    assert!(matches!(
        sybil.validate(),
        Err(FederationContractError::InvalidClearing(_))
    ));
}

#[test]
fn qualification_case_rejects_missing_or_duplicate_requirements_and_blank_notes() {
    let case = FederationQualificationCase {
        id: "admission-review".to_owned(),
        name: "Review before activation".to_owned(),
        requirement_ids: vec!["TRUSTMAX-03".to_owned()],
        scenario: FederationScenarioKind::GovernanceInterop,
        expected_outcome: FederationQualificationOutcome::Pass,
        observed_outcome: FederationQualificationOutcome::Pass,
        notes: "An operator reviewed a remote listing.".to_owned(),
    };
    assert!(case.validate().is_ok());
    let mut empty = case.clone();
    empty.requirement_ids.clear();
    assert!(matches!(
        empty.validate(),
        Err(FederationContractError::InvalidQualificationCase(_))
    ));
    let mut duplicate = case.clone();
    duplicate.requirement_ids.push("TRUSTMAX-03".to_owned());
    assert!(matches!(
        duplicate.validate(),
        Err(FederationContractError::DuplicateValue(_))
    ));
    let mut missing = case;
    missing.notes.clear();
    assert!(matches!(
        missing.validate(),
        Err(FederationContractError::MissingField(_))
    ));
}
