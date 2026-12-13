use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_test_support::prelude::*;

use super::*;
use crate::fee_schedule::{
    build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
    OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope, OpenMarketFeeScheduleIssueRequest,
};

use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner};
use chio_core_types::receipt::lineage::SignedBodyRef;
use std::sync::Arc;

pub(super) fn key(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Subject,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

pub(super) fn id(seed: u8) -> KeyId {
    Keypair::from_seed(&[seed; 32]).public_key().id()
}

pub(super) fn keys() -> Arc<DisjointRoleKeys> {
    static KEYS: std::sync::OnceLock<Arc<DisjointRoleKeys>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        Arc::new(
            DisjointRoleKeys::from_pins((1..=10).map(|seed| {
                (
                    AuthorityRole::Subject,
                    Keypair::from_seed(&[seed; 32]).public_key(),
                )
            }))
            .test_unwrap(),
        )
    })
    .clone()
}

fn verify_fixture(signed: SignedFiscalCharter) -> Result<VerifiedFiscalCharter, FiscalError> {
    static ENROLLMENT: std::sync::OnceLock<FiscalEnrollment> = std::sync::OnceLock::new();
    let enrollment = ENROLLMENT.get_or_init(|| {
        let genesis = charter_builder()
            .sign(&key(9))
            .test_unwrap()
            .body_ref()
            .test_unwrap();
        let mut pins = vec![genesis];
        for (issuer, previous) in [
            (9, genesis),
            (10, genesis),
            (9, SignedBodyRef::from_hex(&"1".repeat(64)).test_unwrap()),
        ] {
            let mut next = charter_builder();
            next.sequence = 2;
            next.predecessor_charter_ref = Some(previous);
            next.issuer_key_id = id(issuer);
            pins.push(
                next.sign(&key(issuer))
                    .test_unwrap()
                    .body_ref()
                    .test_unwrap(),
            );
        }
        FiscalEnrollment::new(keys(), pins)
    });
    VerifiedFiscalCharter::verify(signed, enrollment)
}

fn charter_builder() -> FiscalCharterBuilder {
    FiscalCharterBuilder {
        governing_operator_id: "operator.example".to_string(),
        governed_domains: vec![
            FiscalDomain::TierLimits,
            FiscalDomain::OpenMarketFeeAndBondSchedule,
            FiscalDomain::InsurancePremiumSchedule,
            FiscalDomain::DecisionPremiumBasisPoints,
            FiscalDomain::MarketplaceDiscountPerHundred,
        ],
        signer_keys: vec![id(2), id(1)],
        approval_threshold: 2,
        timelock_seconds: 10,
        proposal_ttl_seconds: 30,
        approval_ttl_seconds: 20,
        issued_at: 10,
        expires_at: 100,
        issued_by: "operator.example".to_string(),
        issuer_key_id: id(9),
        sequence: 1,
        predecessor_charter_ref: None,
    }
}

fn verified_charter() -> VerifiedFiscalCharter {
    verify_fixture(charter_builder().sign(&key(9)).test_unwrap()).test_unwrap()
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".to_string(),
    }
}

fn tier_params() -> FiscalParams {
    FiscalParams::TierLimits {
        ceilings: [usd(100), usd(200), usd(300), usd(400)],
    }
}

fn schedule_builder(domain: FiscalDomain, params: FiscalParams) -> FiscalScheduleBuilder {
    FiscalScheduleBuilder {
        domain,
        params,
        valid_from: 20,
        valid_until: 90,
        issued_at: 20,
        issued_by: "operator.example".to_string(),
    }
}

fn verified_tier_schedule(charter: &VerifiedFiscalCharter) -> VerifiedFiscalSchedule {
    let signed = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .sign(charter, None, &key(9))
        .test_unwrap();
    VerifiedFiscalSchedule::verify(signed, charter, None).test_unwrap()
}

fn resign_charter(mut body: FiscalCharter) -> SignedFiscalCharter {
    body.charter_id = body.expected_id().test_unwrap();
    SignedFiscalCharter::sign(body, &key(9)).test_unwrap()
}

fn resign_schedule(mut body: FiscalSchedule) -> SignedFiscalSchedule {
    body.schedule_id = body.expected_id().test_unwrap();
    SignedFiscalSchedule::sign(body, &key(9)).test_unwrap()
}

fn open_market_params(issued_at: u64, expires_at: Option<u64>) -> FiscalParams {
    let request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "market.example".to_string(),
            allowed_listing_operator_ids: Vec::new(),
            allowed_actor_kinds: Vec::new(),
            allowed_admission_classes: Vec::new(),
            policy_reference: None,
        },
        publication_fee: usd(1),
        dispute_fee: usd(2),
        market_participation_fee: usd(3),
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: usd(10),
            collateral_reference_kind: OpenMarketCollateralReferenceKind::CreditBond,
            slashable: true,
        }],
        issued_by: "operator.example".to_string(),
        issued_at: Some(issued_at),
        expires_at,
        note: None,
    };
    FiscalParams::OpenMarketFeeAndBondSchedule {
        fee_schedule: Box::new(
            build_open_market_fee_schedule_artifact("operator.example", None, &request, issued_at)
                .test_unwrap(),
        ),
    }
}

#[test]
fn builders_produce_deterministic_ids_and_canonical_vectors() {
    let mut reordered = charter_builder();
    reordered.governed_domains.reverse();
    reordered.governed_domains.push(FiscalDomain::TierLimits);
    reordered.signer_keys.reverse();
    let first = charter_builder().build_body().test_unwrap();
    let second = reordered.build_body().test_unwrap();
    assert_eq!(first.charter_id, second.charter_id);
    assert_eq!(first.governed_domains, second.governed_domains);
    assert_eq!(first.signer_set, second.signer_set);

    let charter = verified_charter();
    let first_schedule = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .build_body(&charter, None)
        .test_unwrap();
    let second_schedule = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .build_body(&charter, None)
        .test_unwrap();
    assert_eq!(first_schedule.schedule_id, second_schedule.schedule_id);
}

#[test]
fn signer_set_with_a_repeated_key_id_is_refused() {
    let mut builder = charter_builder();
    builder.signer_keys.push(id(1));
    assert_eq!(
        builder.build_body().err(),
        Some(FiscalError::InvalidField("signer_set.unique"))
    );
}

#[test]
fn unpinned_charter_is_refused() {
    let signed = charter_builder().sign(&key(9)).test_unwrap();
    assert_eq!(
        VerifiedFiscalCharter::verify(signed.clone(), &FiscalEnrollment::new(keys(), [])).err(),
        Some(FiscalError::UnpinnedCharter)
    );
    let wrong = DisjointRoleKeys::from_pins([(
        AuthorityRole::Receipt,
        Keypair::from_seed(&[9; 32]).public_key(),
    )])
    .test_unwrap();
    let pins = FiscalEnrollment::new(Arc::new(wrong), [signed.body_ref().test_unwrap()]);
    assert_eq!(
        VerifiedFiscalCharter::verify(signed, &pins).err(),
        Some(FiscalError::UnresolvedSigner)
    );
}

#[test]
fn signed_artifacts_verify_and_strictly_decode_canonical_bytes() {
    let charter = verified_charter();
    let charter_bytes = charter.canonical_bytes().test_unwrap();
    assert_eq!(
        VerifiedFiscalCharter::from_canonical_bytes(&charter_bytes, &charter.enrollment)
            .test_unwrap()
            .body()
            .charter_id,
        charter.body().charter_id
    );
    let schedule = verified_tier_schedule(&charter);
    let schedule_bytes = schedule.canonical_bytes().test_unwrap();
    assert_eq!(
        VerifiedFiscalSchedule::from_canonical_bytes(&schedule_bytes, &charter, None)
            .test_unwrap()
            .body()
            .schedule_id,
        schedule.body().schedule_id
    );
    let mut noncanonical = charter_bytes;
    noncanonical.push(b'\n');
    assert!(matches!(
        VerifiedFiscalCharter::from_canonical_bytes(&noncanonical,&charter.enrollment),
        Err(FiscalError::Input(source))
            if source.code() == "urn:chio:error:attest:signed-json-noncanonical"
    ));
}

#[test]
fn strict_charter_rejects_unsorted_duplicate_and_misbound_signers() {
    let valid = charter_builder().build_body().test_unwrap();

    let mut unsorted_domains = valid.clone();
    unsorted_domains.governed_domains.reverse();
    assert!(matches!(
        verify_fixture(resign_charter(unsorted_domains)),
        Err(FiscalError::InvalidField("governed_domains.order"))
    ));

    let mut duplicate_domain = valid.clone();
    duplicate_domain
        .governed_domains
        .insert(1, duplicate_domain.governed_domains[0]);
    assert!(matches!(
        verify_fixture(resign_charter(duplicate_domain)),
        Err(FiscalError::InvalidField("governed_domains.order"))
    ));

    let mut unsorted_signers = valid.clone();
    unsorted_signers.signer_set.reverse();
    assert!(matches!(
        verify_fixture(resign_charter(unsorted_signers)),
        Err(FiscalError::InvalidField("signer_set.order"))
    ));

    let mut duplicate_signer = valid.clone();
    duplicate_signer
        .signer_set
        .insert(1, duplicate_signer.signer_set[0].clone());
    assert!(matches!(
        verify_fixture(resign_charter(duplicate_signer)),
        Err(FiscalError::InvalidField("signer_set.key_id_unique"))
    ));

    let mut wrong_key_id = valid;
    wrong_key_id.signer_set[0].key_id = id(5);
    assert!(wrong_key_id.validate().is_err());
}

#[test]
fn charter_rejects_invalid_threshold_durations_expiry_and_lineage() {
    let cases = [
        {
            let mut value = charter_builder();
            value.approval_threshold = 0;
            value
        },
        {
            let mut value = charter_builder();
            value.approval_threshold = 3;
            value
        },
        {
            let mut value = charter_builder();
            value.timelock_seconds = 0;
            value
        },
        {
            let mut value = charter_builder();
            value.proposal_ttl_seconds = value.timelock_seconds;
            value
        },
        {
            let mut value = charter_builder();
            value.expires_at = value.issued_at;
            value
        },
        {
            let mut value = charter_builder();
            value.sequence = 2;
            value
        },
        {
            let mut value = charter_builder();
            value.predecessor_charter_ref =
                Some(SignedBodyRef::from_hex(&"1".repeat(64)).test_unwrap());
            value
        },
    ];
    let expected = [
        FiscalError::InvalidField("approval_threshold"),
        FiscalError::InvalidField("approval_threshold"),
        FiscalError::InvalidField("durations"),
        FiscalError::InvalidField("proposal_ttl_seconds"),
        FiscalError::InvalidField("expires_at"),
        FiscalError::InvalidLineage,
        FiscalError::InvalidLineage,
    ];
    assert_eq!(cases.len(), expected.len());
    for (case, expected) in cases.into_iter().zip(expected) {
        assert_eq!(case.build_body().err(), Some(expected));
    }
}

#[test]
fn params_reject_currency_and_numeric_contract_violations() {
    let mut mixed = [usd(100), usd(200), usd(300), usd(400)];
    mixed[3].currency = "EUR".to_string();
    let invalid = [
        FiscalParams::TierLimits { ceilings: mixed },
        FiscalParams::TierLimits {
            ceilings: [usd(100), usd(90), usd(300), usd(400)],
        },
        FiscalParams::MarketplaceDiscountPerHundred {
            discounts: [0, 25, 101, 100],
        },
        FiscalParams::MarketplaceDiscountPerHundred {
            discounts: [0, 50, 40, 100],
        },
        FiscalParams::DecisionPremiumBasisPoints {
            approve: [100, 90, 300, 400],
            reduce_ceiling: [100, 200, 300, 400],
        },
        FiscalParams::DecisionPremiumBasisPoints {
            approve: [100, 200, 300, 400],
            reduce_ceiling: [100, 199, 300, 400],
        },
        FiscalParams::InsurancePremiumSchedule {
            decline_floor: 500,
            high_risk_floor: 500,
            medium_risk_floor: 700,
            low_risk_floor: 1001,
            score_adjustments_bps: [10_000, 20_000, 50_000],
            behavioral_threshold: 3.0,
            behavioral_penalty_per_sigma: 50,
            behavioral_penalty_cap: 250,
        },
        FiscalParams::InsurancePremiumSchedule {
            decline_floor: 500,
            high_risk_floor: 500,
            medium_risk_floor: 700,
            low_risk_floor: 900,
            score_adjustments_bps: [10_000, 50_000, 20_000],
            behavioral_threshold: f64::INFINITY,
            behavioral_penalty_per_sigma: 50,
            behavioral_penalty_cap: 250,
        },
    ];
    let expected = [
        FiscalError::InvalidField("params.ceilings.currency"),
        FiscalError::InvalidField("params.ceilings.order"),
        FiscalError::InvalidField("params.discounts.range"),
        FiscalError::InvalidField("params.discounts.order"),
        FiscalError::InvalidField("params.approve.order"),
        FiscalError::InvalidField("params.reduce_ceiling.minimum"),
        FiscalError::InvalidField("params.premium_floors"),
        FiscalError::InvalidField("params.score_adjustments_bps.order"),
    ];
    assert_eq!(invalid.len(), expected.len());
    for (params, expected) in invalid.into_iter().zip(expected) {
        assert_eq!(params.validate().err(), Some(expected));
    }
}

#[test]
fn schedule_rejects_domain_charter_expiry_and_currency_mismatch() {
    let charter = verified_charter();
    assert!(matches!(
        schedule_builder(FiscalDomain::InsurancePremiumSchedule, tier_params())
            .build_body(&charter, None),
        Err(FiscalError::InvalidField("domain"))
    ));

    let mut invalid_currency = tier_params();
    if let FiscalParams::TierLimits { ceilings } = &mut invalid_currency {
        ceilings[0].currency = "usd".to_string();
    }
    assert!(matches!(
        schedule_builder(FiscalDomain::TierLimits, invalid_currency).build_body(&charter, None),
        Err(FiscalError::InvalidField("params.ceilings.currency"))
    ));

    let mut expired = schedule_builder(FiscalDomain::TierLimits, tier_params());
    expired.valid_until = charter.body().expires_at + 1;
    assert!(matches!(
        expired.build_body(&charter, None),
        Err(FiscalError::InvalidField("schedule.validity"))
    ));

    let schedule = verified_tier_schedule(&charter);
    let mut wrong_charter = schedule.body().clone();
    wrong_charter.charter_ref = SignedBodyRef::from_hex(&"1".repeat(64)).test_unwrap();
    assert!(matches!(
        VerifiedFiscalSchedule::verify(resign_schedule(wrong_charter), &charter, None),
        Err(FiscalError::InvalidCharterBinding)
    ));
}

#[test]
fn schedule_rejects_lineage_gaps_and_cross_domain_predecessors() {
    let charter = verified_charter();
    let predecessor = verified_tier_schedule(&charter);
    let successor = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .sign(&charter, Some(&predecessor), &key(9))
        .test_unwrap();
    assert_eq!(
        VerifiedFiscalSchedule::verify(successor, &charter, Some(&predecessor))
            .test_unwrap()
            .body()
            .sequence,
        2
    );

    let mut gap = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .build_body(&charter, Some(&predecessor))
        .test_unwrap();
    gap.sequence = 3;
    assert!(matches!(
        VerifiedFiscalSchedule::verify(resign_schedule(gap), &charter, Some(&predecessor)),
        Err(FiscalError::InvalidLineage)
    ));

    assert!(matches!(
        schedule_builder(
            FiscalDomain::MarketplaceDiscountPerHundred,
            FiscalParams::MarketplaceDiscountPerHundred {
                discounts: [0, 10, 20, 30],
            },
        )
        .build_body(&charter, Some(&predecessor)),
        Err(FiscalError::InvalidLineage)
    ));

    let mut successor_builder = charter_builder();
    successor_builder.sequence = 2;
    successor_builder.predecessor_charter_ref = Some(charter.body_ref());
    let successor_charter =
        verify_fixture(successor_builder.sign(&key(9)).test_unwrap()).test_unwrap();
    let replacement = schedule_builder(FiscalDomain::TierLimits, tier_params())
        .sign_rotation_replacement(&successor_charter, &predecessor, &key(9))
        .test_unwrap();
    assert_eq!(
        VerifiedFiscalSchedule::verify_rotation_replacement(
            replacement,
            &successor_charter,
            &predecessor,
        )
        .test_unwrap()
        .body()
        .sequence,
        2
    );

    let mut unrelated_builder = charter_builder();
    unrelated_builder.sequence = 2;
    unrelated_builder.predecessor_charter_ref =
        Some(SignedBodyRef::from_hex(&"1".repeat(64)).test_unwrap());
    let unrelated = verify_fixture(unrelated_builder.sign(&key(9)).test_unwrap()).test_unwrap();
    assert!(matches!(
        schedule_builder(FiscalDomain::TierLimits, tier_params())
            .build_rotation_replacement(&unrelated, &predecessor),
        Err(FiscalError::InvalidLineage)
    ));
}

fn schedule_refusal(
    builder: FiscalScheduleBuilder,
    charter: &VerifiedFiscalCharter,
    signer: &RoleSigner,
) -> Option<FiscalError> {
    let signed = builder.sign(charter, None, signer).test_unwrap();
    assert!(signed.clone().verify(keys().as_ref()).is_ok());
    VerifiedFiscalSchedule::verify(signed, charter, None).err()
}

#[test]
fn schedule_signed_by_a_key_other_than_the_pinned_charter_issuer_is_refused() {
    let charter = verified_charter();
    let builder = || schedule_builder(FiscalDomain::TierLimits, tier_params());

    let mut wrong_issuer_id = builder();
    wrong_issuer_id.issued_by = "operator.other".to_string();
    assert_eq!(
        schedule_refusal(wrong_issuer_id, &charter, &key(9)),
        Some(FiscalError::InvalidField("schedule.issued_by"))
    );
    assert_eq!(
        schedule_refusal(builder(), &charter, &key(1)),
        Some(FiscalError::InvalidField("schedule.issuer_key")),
        "a signer_set member is not the charter issuer"
    );
    assert_eq!(
        schedule_refusal(builder(), &charter, &key(8)),
        Some(FiscalError::InvalidField("schedule.issuer_key"))
    );
    assert_eq!(schedule_refusal(builder(), &charter, &key(9)), None);
}

#[test]
fn schedule_signed_by_the_previous_charter_issuer_refuses_after_rotation() {
    let charter = verified_charter();
    let mut successor_builder = charter_builder();
    successor_builder.sequence = 2;
    successor_builder.predecessor_charter_ref = Some(charter.body_ref());
    successor_builder.issuer_key_id = id(10);
    let successor = verify_fixture(successor_builder.sign(&key(10)).test_unwrap()).test_unwrap();
    let builder = || schedule_builder(FiscalDomain::TierLimits, tier_params());

    assert_eq!(
        schedule_refusal(builder(), &successor, &key(9)),
        Some(FiscalError::InvalidField("schedule.issuer_key"))
    );
    assert_eq!(schedule_refusal(builder(), &successor, &key(10)), None);
}

#[test]
fn open_market_schedule_requires_exact_operator_and_time_binding() {
    let charter = verified_charter();
    let valid = schedule_builder(
        FiscalDomain::OpenMarketFeeAndBondSchedule,
        open_market_params(20, Some(90)),
    )
    .build_body(&charter, None)
    .test_unwrap();
    assert_eq!(valid.domain, FiscalDomain::OpenMarketFeeAndBondSchedule);

    assert!(matches!(
        schedule_builder(
            FiscalDomain::OpenMarketFeeAndBondSchedule,
            open_market_params(19, Some(90)),
        )
        .build_body(&charter, None),
        Err(FiscalError::InvalidField("params.open_market_binding"))
    ));
    assert!(matches!(
        schedule_builder(
            FiscalDomain::OpenMarketFeeAndBondSchedule,
            open_market_params(20, None),
        )
        .build_body(&charter, None),
        Err(FiscalError::InvalidField("params.open_market_binding"))
    ));

    let mut wrong_operator = open_market_params(20, Some(90));
    if let FiscalParams::OpenMarketFeeAndBondSchedule { fee_schedule } = &mut wrong_operator {
        fee_schedule.governing_operator_id = "attacker.example".to_string();
    }
    assert!(matches!(
        schedule_builder(FiscalDomain::OpenMarketFeeAndBondSchedule, wrong_operator,)
            .build_body(&charter, None),
        Err(FiscalError::InvalidField("params.open_market_binding"))
    ));
}

#[test]
fn unknown_schema_self_id_and_signature_tamper_fail_closed() {
    let valid = charter_builder().build_body().test_unwrap();
    let mut unknown = valid.clone();
    unknown.schema = "chio.fiscal.charter.v9".to_string();
    assert!(matches!(
        verify_fixture(resign_charter(unknown)),
        Err(FiscalError::UnknownSchema(_))
    ));

    let mut bad_id = valid.clone();
    bad_id.charter_id = "0".repeat(64);
    let bad_id = SignedFiscalCharter::sign(bad_id, &key(9)).test_unwrap();
    assert!(matches!(
        verify_fixture(bad_id),
        Err(FiscalError::InvalidSelfId)
    ));

    let mut bad_signature = SignedFiscalCharter::sign(valid.clone(), &key(9)).test_unwrap();
    bad_signature.signature = SignedExportEnvelope::sign(valid, &key(8))
        .test_unwrap()
        .signature;
    assert!(matches!(
        verify_fixture(bad_signature),
        Err(FiscalError::InvalidSignature)
    ));

    let charter = verified_charter();
    let schedule = verified_tier_schedule(&charter);
    let mut unknown_schedule = schedule.body().clone();
    unknown_schedule.schema = "chio.fiscal.schedule.v9".to_string();
    assert!(matches!(
        VerifiedFiscalSchedule::verify(resign_schedule(unknown_schedule), &charter, None),
        Err(FiscalError::UnknownSchema(_))
    ));

    let mut bad_schedule_id = schedule.body().clone();
    bad_schedule_id.schedule_id = "0".repeat(64);
    let signed = SignedFiscalSchedule::sign(bad_schedule_id, &key(9)).test_unwrap();
    assert!(matches!(
        VerifiedFiscalSchedule::verify(signed, &charter, None),
        Err(FiscalError::InvalidSelfId)
    ));
}

#[test]
fn open_market_params_refuse_the_renamed_body_field() {
    let params = open_market_params(10, Some(20));
    let mut value = serde_json::to_value(&params).test_unwrap();
    let object = value.as_object_mut().test_unwrap();
    let body = object.remove("feeSchedule").test_unwrap();
    object.insert("legacyBody".to_string(), body);
    let error = serde_json::from_value::<FiscalParams>(value).test_unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("unknown field `legacyBody`, expected `feeSchedule`"),
        "{error}"
    );
    let restored: FiscalParams =
        serde_json::from_value(serde_json::to_value(&params).test_unwrap()).test_unwrap();
    assert_eq!(restored, params);
}

#[test]
fn charter_resigned_by_an_unpinned_key_is_refused_even_with_an_identical_body() {
    let pinned = verified_charter();
    let other = SignedFiscalCharter::sign(pinned.body().clone(), &key(8)).test_unwrap();
    assert_ne!(other.body_ref().test_unwrap(), pinned.body_ref());
    assert_eq!(
        VerifiedFiscalCharter::verify(other, &pinned.enrollment).err(),
        Some(FiscalError::InvalidCharterBinding)
    );
    let mut changed = charter_builder();
    changed.approval_threshold = 1;
    assert_eq!(
        VerifiedFiscalCharter::verify(changed.sign(&key(9)).test_unwrap(), &pinned.enrollment)
            .err(),
        Some(FiscalError::UnpinnedCharter)
    );
}

#[test]
fn charter_re_signed_by_another_key_is_a_different_charter() {
    let pinned = verified_charter();
    let mut other = charter_builder();
    other.issuer_key_id = id(8);
    assert_eq!(
        other.clone().sign(&key(9)).err(),
        Some(FiscalError::InvalidCharterBinding)
    );
    let other = other.sign(&key(8)).test_unwrap();
    assert_ne!(other.body.charter_id, pinned.body().charter_id);
    assert_eq!(
        VerifiedFiscalCharter::verify(other, &pinned.enrollment).err(),
        Some(FiscalError::UnpinnedCharter)
    );
}
