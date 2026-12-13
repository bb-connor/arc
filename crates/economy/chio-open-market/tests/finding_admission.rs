//! Feature-gated coverage for the admission-gated bid seam:
//! `verify_finding_admission` over externally pinned inputs, then
//! `bid_with_finding_admission` delegating to the REAL marketplace
//! `bid()` path for a `finding:<finding_id>` scoped listing.
//!
//! Distinct enrolled Subject, Capability, FindingPool, GovernanceAuthority
//! and OperatorConfig keys model the market. The fiscal resolver verifies
//! an in-memory genesis charter, runtime readiness and continuity checkpoint.

use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_finding::{
    compute_admission_id, compute_allocation_id, compute_authorization_id, compute_finding_id,
    compute_terms_id, sign_finding, verify_finding, Finding, FindingAdmission,
    FindingAuthorityKeyPolicy, FindingBackingRequirement, FindingBondBacking, FindingBondClass,
    FindingChallengeBondLimit, FindingCollateralVault, FindingDescriptor, FindingError,
    FindingEvidenceClass, FindingFeeEvent, FindingFeeTerminalBinding, FindingGuaranteeClass,
    FindingMarketTerms, FindingOutcomeClass, FindingPayee, FindingPoolBinding,
    FindingSellerAuthorization, SignedFindingAdmission, SignedFindingBondBacking,
    SignedFindingMarketTerms, SignedFindingSellerAuthorization, FINDING_ADMISSION_SCHEMA_V1,
    FINDING_BOND_BACKING_SCHEMA_V1, FINDING_MARKET_TERMS_SCHEMA_V1, FINDING_SCHEMA_V1,
    FINDING_SELLER_AUTHORIZATION_SCHEMA_V1,
};
use chio_fiscal::{
    FiscalActivationHistory, FiscalAuthorityState, FiscalBootstrapState, FiscalCharterBuilder,
    FiscalCharterRegistry, FiscalContinuityCheckpointBuilder, FiscalContinuitySnapshot,
    FiscalDomain, FiscalDomainState, FiscalEnrollment, FiscalGenesisPolicy, FiscalResolver,
    FiscalRuntimeAdapter, FiscalRuntimeAdapterRegistry, FiscalRuntimeReadinessBuilder,
    VerifiedFiscalCharter, VerifiedFiscalContinuityCheckpoint, VerifiedFiscalRuntimeReadiness,
    FISCAL_RUNTIME_ADAPTER_COUNT,
};
use chio_open_market::{
    bidding::{
        BidMintContext, BidRequest, BiddingError, RequestedScope, ReservationReceipt,
        SellerCapabilityBinding, SignedBidRequest, SignedReservationReceipt,
        VerifiedReservationReceipt, BID_REQUEST_SCHEMA, RESERVATION_RECEIPT_SCHEMA,
    },
    capability::scope::MonetaryAmount,
    crypto::{AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, RoleSigner},
    evaluation::OpenMarketPenaltyEvaluation,
    evidence::{OpenMarketFinding, OpenMarketFindingCode},
    fee_schedule::{
        build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
        OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope,
        OpenMarketFeeScheduleIssueRequest, SignedOpenMarketFeeSchedule,
    },
    finding_admission::{
        accept_finding_purchase, bid_with_finding_admission, bid_with_finding_purchase,
        verify_finding_admission, verify_finding_admission_for_activation, FindingAdmissionContext,
        FindingAdmissionError, FindingAdmissionPenaltyGate, FindingAllocationSnapshot,
        FindingAllocationStatus, FindingConstituentExpiryBounds, FindingFeeScheduleGate,
        VerifiedFindingPurchaseAsk,
    },
    listing::{
        GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
        GenericListingCompatibilityReference, GenericListingFreshnessState,
        GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
        GenericNamespaceOwnership, GenericRegistryPublisher, GenericRegistryPublisherRole, Listing,
        ListingPricingHint, ListingSla, SignedGenericListing, SignedListingPricingHint,
        GENERIC_LISTING_ARTIFACT_SCHEMA, LISTING_PRICING_HINT_SCHEMA,
    },
    penalty::{OpenMarketPenaltyAction, OpenMarketPenaltyEffectiveState, OpenMarketPenaltyState},
    OpenMarketAuthority,
};
use chio_test_support::prelude::*;
use std::sync::{Arc, LazyLock};

const VENUE_ID: &str = "venue-wedge";
const FINDING_SERVER_ID: &str = "finding-server.seller.example";
const FINDING_LISTING_ID: &str = "listing-finding-admitted-0001";
const NOW: u64 = 1_750_000_000;
const ADMISSION_ISSUED_AT: u64 = 1_700_000_000;
const ADMISSION_EXPIRES_AT: u64 = 1_790_000_000;
/// The finding's own expiry: the caller-resolved earliest bound for the
/// constituents the admission carries only as digests.
const CONSTITUENT_EXPIRES_AT: u64 = 1_792_656_000;
const WINDOW_EXPIRES_AT: u64 = 1_900_000_000;
const STAKE_UNITS: u64 = 50;
const EXPOSURE_UNITS: u64 = 450;
const LOCKED_UNITS: u64 = 500;
const REQUIREMENT_UNITS: u64 = 5_000;

fn hex64(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

fn id(seed: u8) -> KeyId {
    keypair(seed).public_key().id()
}

fn signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn subject(key: &Keypair) -> RoleSigner {
    signer(AuthorityRole::Subject, key)
}

fn market_keys() -> &'static DisjointRoleKeys {
    static KEYS: LazyLock<DisjointRoleKeys> = LazyLock::new(|| {
        use AuthorityRole::{
            Capability, FindingPool, GovernanceAuthority, OperatorConfig, Subject,
        };
        DisjointRoleKeys::from_pins(
            [
                (Subject, 2),  // seller
                (Subject, 4),  // collateral authority
                (Subject, 6),  // admission venue
                (Subject, 11), // finding issuer
                (Subject, 16), // purchase record authority
                (Subject, 17), // failed delivery authority
                (Subject, 21), // listing and pricing
                (Subject, 31), // buyer
                (OperatorConfig, 22),
                (OperatorConfig, 25), // enrolled but not selected for this market
                (Capability, 23),
                (GovernanceAuthority, 24),
                (FindingPool, 41),
                (FindingPool, 42), // independent reservation issuer for substitution tests
            ]
            .map(|(role, seed)| (role, keypair(seed).public_key())),
        )
        .test_expect("enroll independent market roles")
    });
    &KEYS
}

fn market_authority() -> OpenMarketAuthority<'static> {
    let governance = id(24);
    OpenMarketAuthority {
        keys: market_keys(),
        listing: id(21),
        activation: governance,
        charter: governance,
        case: governance,
        fee_schedule: id(22),
        penalty: governance,
        prior_penalty: None,
    }
}

fn finding_artifact_ref(finding: &Finding) -> SignedBodyRef {
    verify_finding(finding, &id(11), market_keys()).test_expect("verify finding before binding")
}

// A reference supplied without its artifact, or an intentionally different
// reference used to exercise a mismatch.
fn reference(fill: char) -> SignedBodyRef {
    SignedBodyRef::from_hex(&hex64(fill)).test_expect("fixed statement reference")
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".to_string(),
    }
}

fn key_policy(seed: u8, label: &str) -> FindingAuthorityKeyPolicy {
    FindingAuthorityKeyPolicy {
        authority_id: format!("authority-{label}"),
        key: id(seed),
        key_epoch: 1,
        valid_from: ADMISSION_ISSUED_AT,
        valid_until: WINDOW_EXPIRES_AT,
        rotation_policy_ref: "rotation-policy-v1".to_string(),
        revocation_status_ref: "revocations/finding-market".to_string(),
    }
}

/// No domain has been activated. The fiscal resolver must authorize the
/// fallback through the market's pinned OperatorConfig key.
fn with_fiscal<T>(run: impl FnOnce(&FiscalResolver<'_>) -> T) -> T {
    let domains = [
        FiscalDomain::TierLimits,
        FiscalDomain::MarketplaceDiscountPerHundred,
        FiscalDomain::DecisionPremiumBasisPoints,
        FiscalDomain::InsurancePremiumSchedule,
        FiscalDomain::OpenMarketFeeAndBondSchedule,
    ];
    let fiscal_keys = Arc::new(
        DisjointRoleKeys::from_pins(
            [51, 52, 58, 59].map(|seed| (AuthorityRole::Subject, keypair(seed).public_key())),
        )
        .test_expect("enroll fiscal signers"),
    );
    let genesis = || FiscalCharterBuilder {
        governing_operator_id: "operator.example".to_owned(),
        governed_domains: domains.to_vec(),
        signer_keys: vec![id(51), id(52)],
        approval_threshold: 2,
        timelock_seconds: 10,
        proposal_ttl_seconds: 100,
        approval_ttl_seconds: 50,
        issued_at: 10,
        expires_at: 1_000,
        issued_by: "operator.example".to_owned(),
        issuer_key_id: id(59),
        sequence: 1,
        predecessor_charter_ref: None,
    };
    let bootstrap = subject(&keypair(59));
    let anchor = subject(&keypair(58));
    let charter_pin = genesis()
        .sign(&bootstrap)
        .test_expect("provision charter")
        .body_ref()
        .test_expect("charter pin");
    let enrollment = FiscalEnrollment::new(fiscal_keys.clone(), [charter_pin]);
    let charter = VerifiedFiscalCharter::verify(
        genesis().sign(&bootstrap).test_expect("sign charter"),
        &enrollment,
    )
    .test_expect("verified fiscal charter");
    let policy = FiscalGenesisPolicy::new(
        "operator.example".to_owned(),
        &charter,
        id(59),
        "fiscal-anchor".to_owned(),
        "fiscal-main".to_owned(),
        1,
        id(58),
        [("USD".to_owned(), [100, 200, 300, 400])].into(),
    )
    .test_expect("fiscal genesis policy");
    let registry = FiscalRuntimeAdapterRegistry::new(
        "build-1".to_owned(),
        "chio.fiscal.runtime.v1".to_owned(),
        (0..FISCAL_RUNTIME_ADAPTER_COUNT)
            .map(|index| {
                FiscalRuntimeAdapter::new(format!("adapter-{index}"), format!("1.{index}"))
                    .test_expect("runtime adapter")
            })
            .collect(),
    )
    .test_expect("runtime registry");
    let readiness = VerifiedFiscalRuntimeReadiness::verify(
        FiscalRuntimeReadinessBuilder {
            readiness_sequence: 1,
            runtime_registry: registry.clone(),
            attested_at: 55,
        }
        .sign(&policy, &anchor)
        .test_expect("sign readiness"),
        &policy,
        registry,
        fiscal_keys.as_ref(),
    )
    .test_expect("verified consumer readiness");
    let charters =
        FiscalCharterRegistry::new(vec![charter.clone()]).test_expect("fiscal charter registry");
    let checkpoint = VerifiedFiscalContinuityCheckpoint::verify(
        FiscalContinuityCheckpointBuilder {
            continuity_sequence: 0,
            previous_checkpoint_ref: None,
            pinned_charter_id: charter.body().charter_id.clone(),
            pinned_charter_ref: charter.body_ref(),
            pinned_charter_sequence: charter.body().sequence,
            runtime_readiness_ref: readiness.body_ref(),
            domains: domains
                .into_iter()
                .map(FiscalDomainState::never_activated)
                .collect(),
            trusted_clock_high_water: 55,
            staged_transition: None,
        }
        .sign(&policy, &anchor)
        .test_expect("sign fiscal checkpoint"),
        &policy,
        &charters,
    )
    .test_expect("verified continuity checkpoint");
    let authority = FiscalAuthorityState::from_checkpoint(
        &policy,
        &checkpoint,
        FiscalBootstrapState::CharterPinned,
    )
    .test_expect("fiscal authority state");
    let history = FiscalActivationHistory::new(Vec::new()).test_expect("empty activation history");
    run(&FiscalResolver {
        continuity: FiscalContinuitySnapshot::Verified(&checkpoint),
        policy: &policy,
        readiness: &readiness,
        activation_history: &history,
        authority: &authority,
        charters: &charters,
        schedules: &[],
        verify_at: checkpoint.body().trusted_clock_high_water,
    })
}

fn sealed_finding() -> Finding {
    let issuer = keypair(11);
    let mut finding = Finding {
        schema: FINDING_SCHEMA_V1.to_string(),
        finding_id: String::new(),
        descriptor: FindingDescriptor {
            topic: "repo:backbay/chio#flaky-suite-investigation".to_string(),
            context_sha256: hex64('a'),
            outcome_class: FindingOutcomeClass::NullResult,
        },
        guarantee_class: FindingGuaranteeClass::DeterministicReplay,
        payload_sha256: hex64('b'),
        payload_media_type: "application/json".to_string(),
        evidence_receipt_ids: vec!["receipt-0001".to_string(), "receipt-0002".to_string()],
        evidence_checkpoint_ref: "checkpoint-0001".to_string(),
        evidence_cost: usd(4_200),
        runtime_assurance_tier: None,
        evidence_class: FindingEvidenceClass::Verified,
        replay_recipe_sha256: Some(hex64('c')),
        intent_commitment_receipt_id: None,
        bond_ref: "bond-req-listing-slashable-01".to_string(),
        status_feed_ref: "finding-status-feed-01".to_string(),
        license_ref: None,
        price_hint_ref: None,
        issuer: issuer.public_key().id(),
        issued_at: ADMISSION_ISSUED_AT,
        expires_at: CONSTITUENT_EXPIRES_AT,
        signature: String::new(),
    };
    finding.finding_id = compute_finding_id(&finding).test_expect("finding id");
    sign_finding(finding, &subject(&issuer)).test_expect("sign finding")
}

fn signed_schedule(
    operator: &Keypair,
    requirement_units: u64,
    slashable: bool,
    currency: &str,
) -> SignedOpenMarketFeeSchedule {
    let request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "https://market.seller.example".to_string(),
            allowed_listing_operator_ids: Vec::new(),
            allowed_actor_kinds: Vec::new(),
            allowed_admission_classes: Vec::new(),
            policy_reference: None,
        },
        publication_fee: usd(5),
        dispute_fee: usd(25),
        market_participation_fee: usd(3),
        bond_requirements: vec![OpenMarketBondRequirement {
            bond_class: OpenMarketBondClass::Listing,
            required_amount: MonetaryAmount {
                units: requirement_units,
                currency: currency.to_string(),
            },
            collateral_reference_kind: OpenMarketCollateralReferenceKind::ExternalReference,
            slashable,
        }],
        issued_by: "governance@seller.example".to_string(),
        issued_at: Some(ADMISSION_ISSUED_AT),
        expires_at: None,
        note: None,
    };
    let artifact = build_open_market_fee_schedule_artifact(
        "https://market.seller.example",
        None,
        &request,
        ADMISSION_ISSUED_AT,
    )
    .test_expect("build fee schedule");
    SignedOpenMarketFeeSchedule::sign(artifact, &signer(AuthorityRole::OperatorConfig, operator))
        .test_expect("sign fee schedule")
}

fn signed_terms(seller: &Keypair, finding: &Finding, expires_at: u64) -> SignedFindingMarketTerms {
    let mut terms = FindingMarketTerms {
        schema: FINDING_MARKET_TERMS_SCHEMA_V1.to_string(),
        terms_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: finding_artifact_ref(finding),
        listing_id: FINDING_LISTING_ID.to_string(),
        seller: seller.public_key().id(),
        backing_requirement: FindingBackingRequirement {
            base_finding_stake: usd(STAKE_UNITS),
            maximum_sale_exposure: usd(EXPOSURE_UNITS),
            collateral_policy: "venue_ledger_exclusive_v1".to_string(),
        },
        filing_window_secs: 86_400,
        claim_window_secs: 604_800,
        appeal_window_secs: 259_200,
        audit_epoch_length_secs: 2_592_000,
        audit_eligible: true,
        decision_rule_refs: vec!["decision/replay-v1".to_string()],
        verifier_profile_ref: reference('3'),
        challenge_bond_limits: vec![FindingChallengeBondLimit {
            guarantee_class: FindingGuaranteeClass::DeterministicReplay,
            min_bond: usd(10),
            max_bond: usd(100),
        }],
        payout_policy: "pro_rata_capped_v1".to_string(),
        issued_at: ADMISSION_ISSUED_AT,
        expires_at,
    };
    terms.terms_id = compute_terms_id(&terms).test_expect("terms id");
    SignedFindingMarketTerms::sign(terms, &subject(seller)).test_expect("sign terms")
}

fn signed_authorization(
    issuer: &Keypair,
    seller: &Keypair,
    finding: &Finding,
) -> SignedFindingSellerAuthorization {
    signed_authorization_at(issuer, seller, finding, ADMISSION_ISSUED_AT)
}

fn signed_authorization_at(
    issuer: &Keypair,
    seller: &Keypair,
    finding: &Finding,
    issued_at: u64,
) -> SignedFindingSellerAuthorization {
    let mut authorization = FindingSellerAuthorization {
        schema: FINDING_SELLER_AUTHORIZATION_SCHEMA_V1.to_string(),
        authorization_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: finding_artifact_ref(finding),
        listing_id: FINDING_LISTING_ID.to_string(),
        issuer: issuer.public_key().id(),
        seller: seller.public_key().id(),
        provider_server_id: FINDING_SERVER_ID.to_string(),
        provider_tool: "read_finding".to_string(),
        payee: FindingPayee::Beneficiary {
            destination: "rail:venue-ledger:seller-42".to_string(),
            currency: "USD".to_string(),
        },
        revocation_status_ref: "revocations/seller-authorization".to_string(),
        issued_at,
        expires_at: WINDOW_EXPIRES_AT,
    };
    authorization.authorization_id =
        compute_authorization_id(&authorization).test_expect("authorization id");
    SignedFindingSellerAuthorization::sign(authorization, &subject(issuer))
        .test_expect("sign seller authorization")
}

fn signed_backing(
    collateral: &Keypair,
    seller: &Keypair,
    finding: &Finding,
    authorization_ref: &SignedBodyRef,
    fee_schedule_ref: &SignedBodyRef,
    terms_ref: &SignedBodyRef,
) -> SignedFindingBondBacking {
    signed_backing_committing(
        collateral,
        seller,
        finding,
        authorization_ref,
        fee_schedule_ref,
        LOCKED_UNITS,
        terms_ref,
    )
}

fn signed_backing_committing(
    collateral: &Keypair,
    seller: &Keypair,
    finding: &Finding,
    authorization_ref: &SignedBodyRef,
    fee_schedule_ref: &SignedBodyRef,
    locked_units: u64,
    terms_ref: &SignedBodyRef,
) -> SignedFindingBondBacking {
    let mut backing = FindingBondBacking {
        schema: FINDING_BOND_BACKING_SCHEMA_V1.to_string(),
        allocation_id: String::new(),
        collateral_authority: collateral.public_key().id(),
        seller: seller.public_key().id(),
        authorization_ref: *authorization_ref,
        finding_id: finding.finding_id.clone(),
        listing_id: FINDING_LISTING_ID.to_string(),
        terms_ref: *terms_ref,
        profile_ref: reference('3'),
        fee_requirement_sha256: hex64('4'),
        fee_schedule_ref: *fee_schedule_ref,
        bond_class: FindingBondClass::Listing,
        locked_amount: usd(locked_units),
        maximum_sale_exposure: usd(EXPOSURE_UNITS),
        claim_horizon_secs: 604_800,
        audit_horizon_secs: 2_592_000,
        appeal_horizon_secs: 259_200,
        settlement_buffer_secs: 86_400,
        vault: FindingCollateralVault::VenueLedger {
            ledger_account: "vault:finding-collateral".to_string(),
            operator_epoch: 1,
        },
        issued_at: ADMISSION_ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    backing.allocation_id = compute_allocation_id(&backing).test_expect("allocation id");
    SignedFindingBondBacking::sign(backing, &subject(collateral)).test_expect("sign backing")
}

struct AdmissionBindings {
    seller_authorization_ref: SignedBodyRef,
    listing_ref: SignedBodyRef,
    pricing_hint_ref: SignedBodyRef,
    terms_ref: SignedBodyRef,
    backing_ref: SignedBodyRef,
    backing_allocation_id: String,
    fee_schedule_ref: SignedBodyRef,
    issued_at: u64,
    expires_at: u64,
}

fn signed_admission(
    venue: &Keypair,
    finding: &Finding,
    bindings: &AdmissionBindings,
) -> SignedFindingAdmission {
    let mut admission = FindingAdmission {
        schema: FINDING_ADMISSION_SCHEMA_V1.to_string(),
        admission_id: String::new(),
        venue: venue.public_key().id(),
        venue_id: VENUE_ID.to_string(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: finding_artifact_ref(finding),
        seller_authorization_ref: bindings.seller_authorization_ref,
        listing_id: FINDING_LISTING_ID.to_string(),
        listing_ref: bindings.listing_ref,
        server_id: FINDING_SERVER_ID.to_string(),
        metadata_url: format!(
            "https://registry.seller.example/finding/{}",
            finding.finding_id
        ),
        pricing_hint_ref: bindings.pricing_hint_ref,
        capability_scope: format!("finding:{}", finding.finding_id),
        publisher_operator_id: "seller-operator".to_string(),
        payee_destination: "rail:venue-ledger:seller-42".to_string(),
        fee_schedule_ref: bindings.fee_schedule_ref,
        verifier_report_id: hex64('7'),
        verifier_report_ref: reference('8'),
        terms_ref: bindings.terms_ref,
        profile_ref: reference('3'),
        fee_terminals: vec![
            FindingFeeTerminalBinding {
                fee_schedule_ref: bindings.fee_schedule_ref,
                event: FindingFeeEvent::Publication,
                payer: "seller-42".to_string(),
                amount: usd(5),
                pool_principal_id: "pool:audit".to_string(),
                rail_destination: "rail:venue-ledger:audit-pool".to_string(),
                instruction_sha256: hex64('9'),
                observation_sha256: hex64('a'),
            },
            FindingFeeTerminalBinding {
                fee_schedule_ref: bindings.fee_schedule_ref,
                event: FindingFeeEvent::ParticipationEpoch { epoch_index: 0 },
                payer: "seller-42".to_string(),
                amount: usd(3),
                pool_principal_id: "pool:audit".to_string(),
                rail_destination: "rail:venue-ledger:audit-pool".to_string(),
                instruction_sha256: hex64('b'),
                observation_sha256: hex64('c'),
            },
        ],
        backing_allocation_id: bindings.backing_allocation_id.to_string(),
        backing_ref: bindings.backing_ref,
        audit_pool: FindingPoolBinding {
            principal_id: "pool:audit".to_string(),
            rail_destination: "rail:venue-ledger:audit-pool".to_string(),
            currency: "USD".to_string(),
            authority_epoch: 1,
        },
        challenge_administration_pool: FindingPoolBinding {
            principal_id: "pool:challenge-admin".to_string(),
            rail_destination: "rail:venue-ledger:challenge-admin".to_string(),
            currency: "USD".to_string(),
            authority_epoch: 1,
        },
        community_fund_destination: "0xcccccccccccccccccccccccccccccccccccccccc".to_string(),
        status_feed_operator_ref: "status-feed/venue-wedge".to_string(),
        reservation_authority: key_policy(41, "reservation"),
        purchase_authority: key_policy(16, "purchase"),
        failed_delivery_authority: key_policy(17, "failed-delivery"),
        issued_at: bindings.issued_at,
        expires_at: bindings.expires_at,
    };
    admission.admission_id = compute_admission_id(&admission).test_expect("admission id");
    SignedFindingAdmission::sign(admission, &subject(venue)).test_expect("sign admission")
}

/// The full artifact web behind one admitted finding listing.
struct Web {
    operator: Keypair,
    venue: Keypair,
    seller: Keypair,
    venue_key: KeyId,
    collateral_key: KeyId,
    finding_issuer: KeyId,
    authority: OpenMarketAuthority<'static>,
    capability: RoleSigner,
    seller_capability: SellerCapabilityBinding,
    side_keys: KeySet,
    finding: Finding,
    schedule: SignedOpenMarketFeeSchedule,
    schedule_ref: SignedBodyRef,
    authorization: SignedFindingSellerAuthorization,
    authorization_ref: SignedBodyRef,
    terms: SignedFindingMarketTerms,
    terms_ref: SignedBodyRef,
    backing: SignedFindingBondBacking,
    backing_ref: SignedBodyRef,
    listing_ref: SignedBodyRef,
    hint_ref: SignedBodyRef,
    admission: SignedFindingAdmission,
}

fn web_with_schedule(requirement_units: u64, slashable: bool, currency: &str) -> Web {
    let operator = keypair(21);
    let venue = keypair(6);
    let seller = keypair(2);
    let collateral = keypair(4);
    let finding = sealed_finding();
    let issuer = keypair(11);
    let schedule = signed_schedule(&keypair(22), requirement_units, slashable, currency);
    let schedule_ref = schedule.body_ref().test_expect("schedule digest");
    let authorization = signed_authorization(&issuer, &seller, &finding);
    let authorization_ref = authorization.body_ref().test_expect("authorization digest");
    let terms = signed_terms(&seller, &finding, WINDOW_EXPIRES_AT);
    let terms_ref = terms.body_ref().test_expect("terms digest");
    let backing = signed_backing(
        &collateral,
        &seller,
        &finding,
        &authorization_ref,
        &schedule_ref,
        &terms_ref,
    );
    let backing_ref = backing.body_ref().test_expect("backing digest");
    // A later bid must present these same listing and pricing statements,
    // even when they are independently re-signed.
    let canonical_listing = finding_listing_entry(
        &operator,
        &finding,
        &format!("finding:{}", finding.finding_id),
        900,
    );
    let listing_ref = canonical_listing
        .listing
        .body_ref()
        .test_expect("listing digest");
    let hint_ref = canonical_listing
        .pricing
        .body_ref()
        .test_expect("hint digest");
    let admission = signed_admission(
        &venue,
        &finding,
        &AdmissionBindings {
            seller_authorization_ref: authorization_ref,
            listing_ref,
            pricing_hint_ref: hint_ref,
            terms_ref,
            backing_ref,
            backing_allocation_id: backing.body.allocation_id.clone(),
            fee_schedule_ref: schedule_ref,
            issued_at: ADMISSION_ISSUED_AT,
            expires_at: ADMISSION_EXPIRES_AT,
        },
    );
    Web {
        venue_key: id(6),
        collateral_key: id(4),
        finding_issuer: id(11),
        authority: market_authority(),
        capability: signer(AuthorityRole::Capability, &keypair(23)),
        seller_capability: SellerCapabilityBinding {
            seller: id(2),
            issuer: id(23),
        },
        side_keys: KeySet::from_untrusted_keys([
            keypair(21).public_key(),
            keypair(31).public_key(),
        ])
        .test_expect("buyer and listing side keys"),
        operator,
        venue,
        seller,
        finding,
        schedule,
        schedule_ref,
        authorization,
        authorization_ref,
        terms,
        terms_ref,
        backing,
        backing_ref,
        listing_ref,
        hint_ref,
        admission,
    }
}

fn base_web() -> Web {
    web_with_schedule(REQUIREMENT_UNITS, true, "USD")
}

impl Web {
    fn context<'a>(&'a self, resolver: &'a FiscalResolver<'a>) -> FindingAdmissionContext<'a> {
        FindingAdmissionContext {
            venue_authority: &self.venue_key,
            venue_id: VENUE_ID,
            now: NOW,
            fee_schedule: &self.schedule,
            fee_schedule_gate: FindingFeeScheduleGate::Fiscal {
                resolver,
                binding: None,
            },
            authority: &self.authority,
            finding_issuer: &self.finding_issuer,
            seller_capability: self.seller_capability,
            seller_authorization: &self.authorization,
            terms: &self.terms,
            backing: &self.backing,
            allocation_snapshot: FindingAllocationSnapshot {
                allocation_id: self.backing.body.allocation_id.clone(),
                backing_ref: self.backing_ref,
                expires_at: self.backing.body.expires_at,
                status: FindingAllocationStatus::Consumed,
                active_admission_id: Some(self.admission.body.admission_id.clone()),
                prepared_admission_id: None,
                accepted_at: ADMISSION_ISSUED_AT,
            },
            bond_backing_observed_at: None,
            penalty_gate: FindingAdmissionPenaltyGate::Ungoverned,
            collateral_authority: &self.collateral_key,
            constituent_expiry_bounds: FindingConstituentExpiryBounds {
                finding: CONSTITUENT_EXPIRES_AT,
                listing: WINDOW_EXPIRES_AT,
                pricing_hint: WINDOW_EXPIRES_AT,
                seller_authorization: WINDOW_EXPIRES_AT,
                profile: WINDOW_EXPIRES_AT,
            },
        }
    }

    fn bindings(&self) -> AdmissionBindings {
        AdmissionBindings {
            seller_authorization_ref: self.authorization_ref,
            listing_ref: self.listing_ref,
            pricing_hint_ref: self.hint_ref,
            terms_ref: self.terms_ref,
            backing_ref: self.backing_ref,
            backing_allocation_id: self.backing.body.allocation_id.clone(),
            fee_schedule_ref: self.schedule_ref,
            issued_at: ADMISSION_ISSUED_AT,
            expires_at: ADMISSION_EXPIRES_AT,
        }
    }
}

fn finding_namespace(operator: &Keypair) -> GenericNamespaceOwnership {
    GenericNamespaceOwnership {
        namespace: "https://registry.seller.example".to_string(),
        owner_id: "seller-operator".to_string(),
        owner_name: Some("Seller Operator".to_string()),
        registry_url: "https://registry.seller.example".to_string(),
        signer: operator.public_key().id(),
        registered_at: 1,
        transferred_from_owner_id: None,
    }
}

fn signed_finding_listing(operator: &Keypair, finding: &Finding) -> SignedGenericListing {
    let body = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: FINDING_LISTING_ID.to_string(),
        namespace: "https://registry.seller.example".to_string(),
        published_at: ADMISSION_ISSUED_AT,
        expires_at: Some(WINDOW_EXPIRES_AT),
        status: GenericListingStatus::Active,
        namespace_ownership: finding_namespace(operator),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: FINDING_SERVER_ID.to_string(),
            display_name: Some("Finding server".to_string()),
            metadata_url: Some(format!(
                "https://registry.seller.example/finding/{}",
                finding.finding_id
            )),
            resolution_url: None,
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: format!("artifact-{FINDING_LISTING_ID}"),
            source_artifact_sha256: hex64('d'),
        },
        boundary: GenericListingBoundary::default(),
    };
    SignedGenericListing::sign(body, &subject(operator)).test_expect("sign finding listing")
}

fn finding_listing_entry(
    operator: &Keypair,
    finding: &Finding,
    capability_scope: &str,
    price_units: u64,
) -> Listing {
    Listing {
        rank: 1,
        listing: signed_finding_listing(operator, finding),
        pricing: SignedListingPricingHint::sign(
            ListingPricingHint {
                schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
                listing_id: FINDING_LISTING_ID.to_string(),
                namespace: "https://registry.seller.example".to_string(),
                provider_operator_id: "seller-operator".to_string(),
                capability_scope: capability_scope.to_string(),
                price_per_call: usd(price_units),
                sla: ListingSla {
                    max_latency_ms: 200,
                    availability_bps: 9_995,
                    throughput_rps: 100,
                },
                revocation_rate_bps: 5,
                recent_receipts_volume: 2_500,
                issued_at: ADMISSION_ISSUED_AT,
                expires_at: WINDOW_EXPIRES_AT,
            },
            &subject(operator),
        )
        .test_expect("sign finding pricing hint"),
        publisher: GenericRegistryPublisher {
            role: GenericRegistryPublisherRole::Origin,
            operator_id: "seller-operator".to_string(),
            operator_name: Some("Seller Operator".to_string()),
            registry_url: "https://registry.seller.example".to_string(),
            upstream_registry_urls: Vec::new(),
        },
        freshness: GenericListingReplicaFreshness {
            state: GenericListingFreshnessState::Fresh,
            age_secs: 20,
            max_age_secs: 300,
            valid_until: WINDOW_EXPIRES_AT,
            generated_at: NOW - 20,
        },
    }
}

fn signed_reservation(
    ask: &VerifiedFindingPurchaseAsk,
    receipt_id: &str,
    units: u64,
    seed: u8,
) -> SignedReservationReceipt {
    let receipt = ReservationReceipt {
        schema: RESERVATION_RECEIPT_SCHEMA.to_owned(),
        receipt_id: receipt_id.to_owned(),
        agent_id: ask.body.agent_id.clone(),
        listing_id: ask.body.listing_id.clone(),
        // The v1 field has no signature-independent ask binding. A well-formed
        // placeholder must never suffice for purchase acceptance (S-3).
        ask_digest: hex64('d'),
        reserved_amount: usd(units),
    };
    SignedReservationReceipt::sign(receipt, &signer(AuthorityRole::FindingPool, &keypair(seed)))
        .test_expect("sign reservation")
}

fn verified_reservation(
    ask: &VerifiedFindingPurchaseAsk,
    receipt_id: &str,
    units: u64,
    seed: u8,
) -> VerifiedReservationReceipt {
    VerifiedReservationReceipt::from_signed(
        &signed_reservation(ask, receipt_id, units, seed),
        &id(seed),
        market_keys(),
    )
    .test_expect("verify reservation under the specified FindingPool pin")
}

fn finding_bid_request(finding: &Finding, max_price_units: u64) -> BidRequest {
    BidRequest {
        schema: BID_REQUEST_SCHEMA.to_string(),
        agent_id: "buyer-agent-7".to_string(),
        payout_destination: None,
        listing_id: FINDING_LISTING_ID.to_string(),
        max_price_per_call: usd(max_price_units),
        window_seconds: 3_600,
        requested_scope: RequestedScope {
            server_id: FINDING_SERVER_ID.to_string(),
            tool_name: "read_finding".to_string(),
            max_invocations: Some(1),
            capability_scope_prefix: format!("finding:{}", finding.finding_id),
        },
        issued_at: NOW,
    }
}

#[test]
fn admitted_finding_clears_the_real_bid_path() {
    with_fiscal(|resolver| {
        let web = base_web();
        let context = web.context(resolver);
        let witness =
            verify_finding_admission(&web.admission, &context).test_expect("admission verifies");
        let expected_scope = format!("finding:{}", web.finding.finding_id);
        assert_eq!(witness.finding_id(), web.finding.finding_id);
        assert_eq!(witness.listing_id(), FINDING_LISTING_ID);
        assert_eq!(witness.capability_scope(), expected_scope);
        assert_eq!(witness.expires_at(), ADMISSION_EXPIRES_AT);
        assert_eq!(witness.admission().venue_id, VENUE_ID);

        let agent = keypair(31);
        let listing = finding_listing_entry(&web.operator, &web.finding, &expected_scope, 900);
        assert_eq!(listing.pricing.body.capability_scope, expected_scope);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign finding bid");
        let ask = bid_with_finding_admission(
            &request,
            BidMintContext {
                listing: &listing,
                issuer: &web.capability,
                issuer_id: web.seller_capability.issuer,
                listing_signer: web.authority.listing,
                agent_subject: agent.public_key().id(),
                side_keys: &web.side_keys,
                token_id: "finding-token-0001".to_string(),
                now: NOW,
                grant_constraints: Vec::new(),
                dpop_required: None,
            },
            &witness,
        )
        .test_expect("admitted finding bid clears the marketplace path");

        assert_eq!(ask.body.listing_id, FINDING_LISTING_ID);
        assert_eq!(ask.body.quoted_price.units, 900);
        let grant = ask
            .body
            .token_offer
            .scope
            .grants
            .first()
            .test_expect("one grant");
        assert_eq!(grant.server_id, FINDING_SERVER_ID);
        assert_eq!(grant.tool_name, "read_finding");
        assert_eq!(grant.max_invocations, Some(1));
        assert_eq!(grant.max_total_cost, Some(usd(900)));
    });
}

include!("finding_admission/fee_schedule_lifecycle.rs");
include!("finding_admission/review_round_regressions.rs");

#[test]
fn admission_keeps_resigned_terms_but_refuses_a_signature_from_another_statement() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let expected = web.admission.body_ref().test_expect("admission reference");
        web.terms = SignedFindingMarketTerms::sign(web.terms.body.clone(), &subject(&web.seller))
            .test_expect("re-sign the original terms");
        assert_eq!(
            web.terms.body_ref().test_expect("same terms"),
            web.terms_ref
        );
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admit the re-signed statement");
        assert_eq!(witness.admission_ref(), expected);

        let other = signed_terms(&web.seller, &web.finding, WINDOW_EXPIRES_AT - 1);
        assert_ne!(
            other.body_ref().test_expect("different terms"),
            web.terms_ref
        );
        web.terms.signature = other.signature;
        assert_eq!(
            web.terms.body_ref().test_expect("unchanged body"),
            web.terms_ref
        );
        assert_eq!(
            verify_finding_admission(&web.admission, &web.context(resolver)).err(),
            Some(FindingAdmissionError::TermsEnvelope(
                FindingError::EnvelopeSignatureInvalid("market_terms")
            ))
        );
    });
}

#[test]
fn admission_refuses_subject_keys_in_place_of_the_seller_capability_pin() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut context = web.context(resolver);
        verify_finding_admission(&web.admission, &context).test_expect("distinct seller issuer");
        for issuer in [web.finding_issuer, web.seller_capability.seller] {
            context.seller_capability.issuer = issuer;
            assert_eq!(
                verify_finding_admission(&web.admission, &context).err(),
                Some(FindingAdmissionError::Bidding(
                    BiddingError::AuthorityMismatch
                ))
            );
        }
        context.seller_capability.issuer = web.venue_key;
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::Bidding(
                BiddingError::UnresolvedSigner
            ))
        );
    });
}

#[test]
fn wrong_venue_key_rejects() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        web.venue_key = id(9);
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::AdmissionEnvelope(FindingError::AuthorityMismatch("admission"))
        );
    });
}

#[test]
fn expired_admission_rejects() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut context = web.context(resolver);
        context.now = ADMISSION_EXPIRES_AT;
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::AdmissionExpired);
    });
}

#[test]
fn future_issued_admission_rejects() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let authorization = signed_authorization_at(
            &keypair(11),
            &web.seller,
            &web.finding,
            ADMISSION_ISSUED_AT - 1,
        );
        let authorization_ref = authorization.body_ref().test_expect("authorization digest");
        let backing = signed_backing(
            &keypair(4),
            &web.seller,
            &web.finding,
            &authorization_ref,
            &web.schedule_ref,
            &web.terms_ref,
        );
        let backing_ref = backing.body_ref().test_expect("backing digest");
        let mut bindings = web.bindings();
        bindings.seller_authorization_ref = authorization_ref;
        bindings.backing_ref = backing_ref;
        bindings.backing_allocation_id = backing.body.allocation_id.clone();
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        web.authorization = authorization;
        web.authorization_ref = authorization_ref;
        web.backing = backing;
        web.backing_ref = backing_ref;
        let mut context = web.context(resolver);
        context.now = ADMISSION_ISSUED_AT - 1;
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::AdmissionNotYetLive);
    });
}

#[test]
fn terms_digest_mismatch_rejects() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let mut bindings = web.bindings();
        bindings.terms_ref = reference('f');
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::TermsDigestMismatch);
    });
}

#[test]
fn terms_identity_must_match_every_admission_binding() {
    enum TermsBinding {
        FindingId,
        FindingArtifact,
        ListingId,
        VerifierProfile,
    }

    with_fiscal(|resolver| {
        for (mismatch, binding) in [
            ("finding id", TermsBinding::FindingId),
            ("finding artifact", TermsBinding::FindingArtifact),
            ("listing id", TermsBinding::ListingId),
            ("verifier profile", TermsBinding::VerifierProfile),
        ] {
            let mut web = base_web();
            let mut terms = web.terms.body.clone();
            match binding {
                TermsBinding::FindingId => terms.finding_id = hex64('f'),
                TermsBinding::FindingArtifact => terms.finding_artifact_ref = reference('f'),
                TermsBinding::ListingId => terms.listing_id = "listing-other".to_string(),
                TermsBinding::VerifierProfile => {
                    terms.verifier_profile_ref = reference('e');
                }
            }
            terms.terms_id = String::new();
            terms.terms_id = compute_terms_id(&terms).test_expect("mismatched terms id");
            web.terms = SignedFindingMarketTerms::sign(terms, &subject(&web.seller))
                .test_expect("sign mismatched terms");
            web.terms_ref = web.terms.body_ref().test_expect("mismatched terms digest");
            let bindings = web.bindings();
            web.admission = signed_admission(&web.venue, &web.finding, &bindings);

            assert_eq!(
                verify_finding_admission(&web.admission, &web.context(resolver)).err(),
                Some(FindingAdmissionError::TermsIdentityMismatch),
                "{mismatch} mismatch must deny"
            );
        }
    });
}

#[test]
fn backing_digest_mismatch_rejects() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let mut bindings = web.bindings();
        bindings.backing_ref = reference('f');
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::BackingDigestMismatch);
    });
}

#[test]
fn consumed_allocation_must_name_the_active_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut context = web.context(resolver);
        context.allocation_snapshot.active_admission_id = None;
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::AdmissionNotActiveForAllocation
        );

        context.allocation_snapshot.active_admission_id = Some(hex64('f'));
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::AdmissionNotActiveForAllocation
        );
    });
}

#[test]
fn activation_and_current_admission_require_distinct_allocation_states() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut context = web.context(resolver);

        // The post-transaction state is consumed by this exact active
        // admission, so it produces the bid witness.
        verify_finding_admission(&web.admission, &context)
            .test_expect("consumed allocation backs the active admission");
        assert_eq!(
            verify_finding_admission_for_activation(&web.admission, &context).err(),
            Some(FindingAdmissionError::AllocationUnavailableForActivation)
        );

        // A byte-identical durable prepare replay still owns the consumed
        // allocation, but it is not yet an active admission and cannot
        // produce a bid witness.
        context.allocation_snapshot.active_admission_id = None;
        context.allocation_snapshot.prepared_admission_id =
            Some(web.admission.body.admission_id.clone());
        verify_finding_admission_for_activation(&web.admission, &context)
            .test_expect("exact prepared replay may resume activation");
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::AdmissionNotActiveForAllocation)
        );

        context.allocation_snapshot.prepared_admission_id = Some(hex64('f'));
        assert_eq!(
            verify_finding_admission_for_activation(&web.admission, &context).err(),
            Some(FindingAdmissionError::AllocationUnavailableForActivation)
        );

        // Before the transaction the same exact allocation is available
        // and unbound. It may pass activation validation but cannot
        // produce a spendable admission witness.
        context.allocation_snapshot.status = FindingAllocationStatus::Available;
        context.allocation_snapshot.active_admission_id = None;
        context.allocation_snapshot.prepared_admission_id = None;
        verify_finding_admission_for_activation(&web.admission, &context)
            .test_expect("available allocation may enter activation");
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::AdmissionNotActiveForAllocation)
        );
    });
}

#[test]
fn expired_released_or_mismatched_allocation_snapshot_rejects() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut context = web.context(resolver);
        context.allocation_snapshot.status = FindingAllocationStatus::Expired;
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::AllocationExpired)
        );

        context = web.context(resolver);
        context.allocation_snapshot.status = FindingAllocationStatus::Released;
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::AllocationReleased)
        );

        context = web.context(resolver);
        context.allocation_snapshot.backing_ref = reference('f');
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::AllocationSnapshotMismatch)
        );
    });
}

#[test]
fn bond_backing_observed_before_the_allocation_rejects() {
    with_fiscal(|resolver| {
        let web = base_web();
        // Observed at the same instant the allocation was registered: the
        // observation cannot have seen this collateral.
        let mut context = web.context(resolver);
        context.bond_backing_observed_at = Some(context.allocation_snapshot.accepted_at);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::BondObservationBeforeAllocation
        );

        // Observed strictly after registration: the ordering holds.
        let mut context = web.context(resolver);
        context.bond_backing_observed_at = Some(context.allocation_snapshot.accepted_at + 1);
        verify_finding_admission(&web.admission, &context).test_expect("ordered observation");

        // No affirmative bond claim carries no ordering obligation.
        let context = web.context(resolver);
        assert!(context.bond_backing_observed_at.is_none());
        verify_finding_admission(&web.admission, &context).test_expect("no bond claim");
    });
}

/// A penalty evaluation over the named listing, shaped by the caller.
fn penalty_evaluation_for(listing_id: &str) -> OpenMarketPenaltyEvaluation {
    OpenMarketPenaltyEvaluation {
        listing_id: listing_id.to_string(),
        namespace: "https://registry.seller.example".to_string(),
        fee_schedule_id: "fee-schedule-01".to_string(),
        charter_id: "charter-01".to_string(),
        case_id: "case-01".to_string(),
        penalty_id: "penalty-01".to_string(),
        governing_operator_id: "governing-operator".to_string(),
        action: OpenMarketPenaltyAction::SlashBond,
        state: OpenMarketPenaltyState::Enforced,
        effective_state: OpenMarketPenaltyEffectiveState::BondSlashed,
        evaluated_at: NOW,
        publication_fee: None,
        dispute_fee: None,
        market_participation_fee: None,
        bond_requirement: None,
        blocks_admission: true,
        findings: Vec::new(),
    }
}

#[test]
fn blocking_penalty_evaluation_rejects_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        let evaluation = penalty_evaluation_for(&web.admission.body.listing_id);
        let mut context = web.context(resolver);
        context.penalty_gate = FindingAdmissionPenaltyGate::Evaluated(&evaluation);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::AdmissionBlockedByPenalty);
    });
}

#[test]
fn penalty_evaluation_for_another_listing_rejects_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        // A clear evaluation, but over some other listing: it says nothing
        // about the one being admitted, so it must not stand in for it.
        let mut evaluation = penalty_evaluation_for("listing-elsewhere-0001");
        evaluation.state = OpenMarketPenaltyState::Reversed;
        evaluation.effective_state = OpenMarketPenaltyEffectiveState::Reversed;
        evaluation.blocks_admission = false;
        let mut context = web.context(resolver);
        context.penalty_gate = FindingAdmissionPenaltyGate::Evaluated(&evaluation);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::PenaltyEvaluationMismatch);
    });
}

#[test]
fn unresolved_penalty_evaluation_rejects_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        // An evaluation that failed carries findings and no blocking
        // verdict; it establishes nothing, so it admits nothing.
        let mut evaluation = penalty_evaluation_for(&web.admission.body.listing_id);
        evaluation.blocks_admission = false;
        evaluation.findings = vec![OpenMarketFinding {
            code: OpenMarketFindingCode::PenaltyUnverifiable,
            message: "penalty envelope did not verify".to_string(),
        }];
        let mut context = web.context(resolver);
        context.penalty_gate = FindingAdmissionPenaltyGate::Evaluated(&evaluation);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::PenaltyEvaluationUnresolved);
    });
}

#[test]
fn clear_penalty_evaluation_admits() {
    with_fiscal(|resolver| {
        let web = base_web();
        // A reversed penalty no longer blocks, so the same gate that
        // refuses an enforced one must admit here.
        let mut evaluation = penalty_evaluation_for(&web.admission.body.listing_id);
        evaluation.action = OpenMarketPenaltyAction::ReverseSlash;
        evaluation.state = OpenMarketPenaltyState::Reversed;
        evaluation.effective_state = OpenMarketPenaltyEffectiveState::Reversed;
        evaluation.blocks_admission = false;
        let mut context = web.context(resolver);
        context.penalty_gate = FindingAdmissionPenaltyGate::Evaluated(&evaluation);
        verify_finding_admission(&web.admission, &context).test_expect("clear penalty state");
    });
}

#[test]
fn undersized_listing_requirement_rejects() {
    with_fiscal(|resolver| {
        let web = web_with_schedule(STAKE_UNITS + EXPOSURE_UNITS - 1, true, "USD");
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::ListingRequirementUndersized);
    });
}

#[test]
fn non_slashable_listing_requirement_rejects() {
    with_fiscal(|resolver| {
        let web = web_with_schedule(REQUIREMENT_UNITS, false, "USD");
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::ListingRequirementNotSlashable);
    });
}

#[test]
fn wrong_currency_requirement_rejects() {
    with_fiscal(|resolver| {
        let web = web_with_schedule(REQUIREMENT_UNITS, true, "EUR");
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::CurrencyMismatch);
    });
}

#[test]
fn admission_expiry_past_a_constituent_rejects() {
    with_fiscal(|resolver| {
        // Caller-resolved finding bound.
        let web = base_web();
        let mut context = web.context(resolver);
        context.constituent_expiry_bounds.finding = ADMISSION_EXPIRES_AT - 1;
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::ExpiryBeyondConstituent("finding")
        );

        // A terms window shorter than the admission window.
        let mut web = base_web();
        web.terms = signed_terms(&web.seller, &web.finding, ADMISSION_EXPIRES_AT - 1);
        web.terms_ref = web.terms.body_ref().test_expect("short terms digest");
        let bindings = web.bindings();
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        let context = web.context(resolver);
        let error = verify_finding_admission(&web.admission, &context).test_unwrap_err();
        assert_eq!(
            error,
            FindingAdmissionError::ExpiryBeyondConstituent("terms")
        );
    });
}

#[test]
fn scope_mismatch_at_bid_time_rejects() {
    with_fiscal(|resolver| {
        let web = base_web();
        let context = web.context(resolver);
        let witness =
            verify_finding_admission(&web.admission, &context).test_expect("admission verifies");

        let agent = keypair(31);
        let other_scope = format!("finding:{}", hex64('f'));
        let listing = finding_listing_entry(&web.operator, &web.finding, &other_scope, 900);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign finding bid");
        let error = bid_with_finding_admission(
            &request,
            BidMintContext {
                listing: &listing,
                issuer: &web.capability,
                issuer_id: web.seller_capability.issuer,
                listing_signer: web.authority.listing,
                agent_subject: agent.public_key().id(),
                side_keys: &web.side_keys,
                token_id: "finding-token-0002".to_string(),
                now: NOW,
                grant_constraints: Vec::new(),
                dpop_required: None,
            },
            &witness,
        )
        .test_unwrap_err();
        assert_eq!(error, FindingAdmissionError::ScopeMismatch);
    });
}

#[test]
fn bid_rejects_a_listing_the_admission_was_not_issued_for() {
    with_fiscal(|resolver| {
        let web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
        let agent = keypair(31);
        let expected_scope = format!("finding:{}", web.finding.finding_id);
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission verifies");

        // Same finding and the same advertised scope, but a different
        // listing envelope: scope equality alone would let this ride an
        // admission issued for another listing.
        let other_listing =
            finding_listing_entry(&web.operator, &web.finding, &expected_scope, 901);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 901), &subject(&agent))
                .test_expect("sign bid request");
        let outcome = bid_with_finding_admission(
            &request,
            BidMintContext {
                listing: &other_listing,
                issuer: &web.capability,
                issuer_id: web.seller_capability.issuer,
                listing_signer: web.authority.listing,
                agent_subject: agent.public_key().id(),
                side_keys: &web.side_keys,
                token_id: "finding-token-0002".to_string(),
                now: NOW,
                grant_constraints: Vec::new(),
                dpop_required: None,
            },
            &witness,
        );
        assert_eq!(
            outcome.err(),
            Some(FindingAdmissionError::PricingHintMismatch)
        );
    });
}

#[test]
fn backing_locked_below_the_promised_sum_rejects() {
    with_fiscal(|resolver| {
        let mut web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
        // The schedule requirement stays adequate; only the collateral
        // actually locked falls short of stake plus exposure.
        let underfunded = signed_backing_committing(
            &keypair(4),
            &web.seller,
            &web.finding,
            &web.authorization_ref,
            &web.schedule_ref,
            STAKE_UNITS + EXPOSURE_UNITS - 1,
            &web.terms_ref,
        );
        web.backing_ref = underfunded.body_ref().test_expect("backing digest");
        web.backing = underfunded;
        let bindings = web.bindings();
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        assert_eq!(
            verify_finding_admission(&web.admission, &web.context(resolver)).err(),
            Some(FindingAdmissionError::BackingUnderfunded)
        );
    });
}

#[test]
fn fee_schedule_digest_mismatch_rejects() {
    with_fiscal(|resolver| {
        let mut web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
        let mut bindings = web.bindings();
        bindings.fee_schedule_ref = reference('9');
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        assert_eq!(
            verify_finding_admission(&web.admission, &web.context(resolver)).err(),
            Some(FindingAdmissionError::FeeScheduleDigestMismatch)
        );
    });
}

#[test]
fn admission_expiry_is_bounded_by_every_constituent() {
    with_fiscal(|resolver| {
        for label in [
            "finding",
            "listing",
            "pricing_hint",
            "seller_authorization",
            "profile",
        ] {
            let web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
            let mut narrowed = web.context(resolver);
            let expires_at = ADMISSION_EXPIRES_AT - 1;
            match label {
                "finding" => narrowed.constituent_expiry_bounds.finding = expires_at,
                "listing" => narrowed.constituent_expiry_bounds.listing = expires_at,
                "pricing_hint" => narrowed.constituent_expiry_bounds.pricing_hint = expires_at,
                "seller_authorization" => {
                    narrowed.constituent_expiry_bounds.seller_authorization = expires_at;
                }
                "profile" => narrowed.constituent_expiry_bounds.profile = expires_at,
                _ => unreachable!(),
            }
            let outcome = verify_finding_admission(&web.admission, &narrowed);
            assert_eq!(
                outcome.err(),
                Some(FindingAdmissionError::ExpiryBeyondConstituent(label)),
                "bound {label} did not deny an over-long admission",
            );
        }

        for label in [
            "reservation_authority",
            "purchase_authority",
            "failed_delivery_authority",
        ] {
            let mut web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
            let mut admission = web.admission.body.clone();
            match label {
                "reservation_authority" => {
                    admission.reservation_authority.valid_until = ADMISSION_EXPIRES_AT - 1;
                }
                "purchase_authority" => {
                    admission.purchase_authority.valid_until = ADMISSION_EXPIRES_AT - 1;
                }
                "failed_delivery_authority" => {
                    admission.failed_delivery_authority.valid_until = ADMISSION_EXPIRES_AT - 1;
                }
                _ => unreachable!(),
            }
            admission.admission_id = compute_admission_id(&admission).test_expect("admission id");
            web.admission = SignedFindingAdmission::sign(admission, &subject(&web.venue))
                .test_expect("sign narrowed admission");
            let context = web.context(resolver);
            assert_eq!(
                verify_finding_admission(&web.admission, &context).err(),
                Some(FindingAdmissionError::ExpiryBeyondConstituent(label)),
                "bound {label} did not deny an over-long admission",
            );
        }

        let mut web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
        let mut backing = web.backing.body.clone();
        backing.expires_at = ADMISSION_EXPIRES_AT - 1;
        backing.allocation_id = compute_allocation_id(&backing).test_expect("allocation id");
        web.backing = SignedFindingBondBacking::sign(backing, &subject(&keypair(4)))
            .test_expect("sign narrowed backing");
        web.backing_ref = web.backing.body_ref().test_expect("backing digest");
        let mut admission = web.admission.body.clone();
        admission.backing_allocation_id = web.backing.body.allocation_id.clone();
        admission.backing_ref = web.backing_ref;
        admission.admission_id = compute_admission_id(&admission).test_expect("admission id");
        web.admission = SignedFindingAdmission::sign(admission, &subject(&web.venue))
            .test_expect("sign backing-bounded admission");
        let context = web.context(resolver);
        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::ExpiryBeyondConstituent("backing"))
        );
    });
}

#[test]
fn backing_committing_other_terms_rejects() {
    with_fiscal(|resolver| {
        let mut web = web_with_schedule(REQUIREMENT_UNITS, true, "USD");
        // A well-formed allocation for this seller, finding, and listing
        // that was sized against different terms than the admission cites.
        let foreign = signed_backing_committing(
            &keypair(4),
            &web.seller,
            &web.finding,
            &web.authorization_ref,
            &web.schedule_ref,
            LOCKED_UNITS,
            &reference('f'),
        );
        web.backing_ref = foreign.body_ref().test_expect("backing digest");
        web.backing = foreign;
        let bindings = web.bindings();
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);
        assert_eq!(
            verify_finding_admission(&web.admission, &web.context(resolver)).err(),
            Some(FindingAdmissionError::BackingBindingMismatch)
        );
    });
}

#[path = "finding_admission/purchase_mint.rs"]
mod purchase_mint;
use purchase_mint::{purchase_mint_context, signed_purchase_ask};
