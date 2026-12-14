//! Direct coverage for `verify_purchase_context_pure`, the deterministic
//! decision that a buyer-presented purchase context is genuine.
//!
//! Each original is signed by a role-bound key. A complete v1 presentation
//! must reach the exact missing-evidence refusal. Negative controls change
//! one binding at a time and must fail earlier for the specified reason.

use chio_core_types::receipt::lineage::{SignedBodyRef, SignedExportEnvelope, SignedExportPayload};
use chio_finding::{
    compute_admission_id, compute_allocation_id, compute_authorization_id, compute_finding_id,
    compute_profile_id, compute_report_id, compute_terms_id, finding_checkpoint_log_id,
    sign_finding, verify_finding, Finding, FindingAdmission, FindingAuthorityKeyPolicy,
    FindingBackingRequirement, FindingBbsIssuerPolicy, FindingBondBacking, FindingBondClass,
    FindingChallengeBondLimit, FindingChallengeVerifierProfile, FindingCheckpointLogPolicy,
    FindingCollateralVault, FindingDescriptor, FindingError, FindingEvidenceClass,
    FindingFacetKind, FindingFacetOutcome, FindingFacetResult, FindingFeeEvent,
    FindingFeeTerminalBinding, FindingGuaranteeClass, FindingMarketTerms, FindingOutcomeClass,
    FindingPayee, FindingPoolBinding, FindingPredicate, FindingPurchaseContext, FindingReceiptRole,
    FindingReceiptSignerRole, FindingResourceCaps, FindingSellerAuthorization,
    FindingVerifierReport, SignedFindingAdmission, SignedFindingBondBacking,
    SignedFindingChallengeVerifierProfile, SignedFindingMarketTerms,
    SignedFindingSellerAuthorization, SignedFindingVerifierReport, FINDING_ADMISSION_SCHEMA_V1,
    FINDING_BOND_BACKING_SCHEMA_V1, FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1,
    FINDING_MARKET_TERMS_SCHEMA_V1, FINDING_SCHEMA_V1, FINDING_SELLER_AUTHORIZATION_SCHEMA_V1,
    FINDING_VERIFIER_REPORT_SCHEMA_V1, PURCHASE_CONTEXT_MAX_ENCODED_BYTES, PURCHASE_CONTEXT_SCHEMA,
};
use chio_open_market::{
    bidding::{
        bid, AcceptedBid, BidMintContext, BidRequest, RequestedScope, ReservationReceipt,
        SellerCapabilityBinding, SignedAcceptedBid, SignedAskResponse, SignedBidRequest,
        SignedReservationReceipt, ACCEPTED_BID_SCHEMA, BID_REQUEST_SCHEMA,
        RESERVATION_RECEIPT_SCHEMA,
    },
    canonical_json_bytes,
    capability::{
        scope::{Constraint, FindingPurchaseMarkerV1, FindingSettlementSelector, MonetaryAmount},
        token::CapabilityToken,
    },
    crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, RoleSigner},
    fee_schedule::{
        build_open_market_fee_schedule_artifact, OpenMarketBondClass, OpenMarketBondRequirement,
        OpenMarketCollateralReferenceKind, OpenMarketEconomicsScope,
        OpenMarketFeeScheduleIssueRequest, SignedOpenMarketFeeSchedule,
    },
    listing::{
        GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
        GenericListingCompatibilityReference, GenericListingFreshnessState,
        GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
        GenericNamespaceOwnership, GenericRegistryPublisher, GenericRegistryPublisherRole, Listing,
        ListingPricingHint, ListingSla, SignedGenericListing, SignedListingPricingHint,
        GENERIC_LISTING_ARTIFACT_SCHEMA, LISTING_PRICING_HINT_SCHEMA,
    },
    purchase_verification::{
        derive_payment_operation_id, derive_purchase_intent_id, verify_purchase_context_pure,
        PurchaseVerificationAuthorities, PurchaseVerificationError, PurchaseVerificationInputs,
        PurchaseVerificationOutcome,
    },
};
use chio_test_support::prelude::*;
use std::sync::Arc;

const VENUE_ID: &str = "venue-wedge";
const SERVER_ID: &str = "finding-server.seller.example";
const LISTING_ID: &str = "listing-finding-purchase-0001";
const TOOL_NAME: &str = "read_finding";
const AGENT_ID: &str = "buyer-agent-7";
const NAMESPACE: &str = "https://registry.seller.example";
const OPERATOR_ID: &str = "seller-operator";
const RESERVATION_ID: &str = "reservation-0001";
const RESERVATION_STORE_KEY: &str = "reservations/listing-finding-purchase-0001/reservation-0001";
const TOKEN_ID: &str = "finding-purchase-token-0001";
const MEDIA_TYPE: &str = "application/json";
const PAYOUT_DESTINATION: &str = "rail:venue-ledger:seller-42";
const ISSUED_AT: u64 = 1_700_000_000;
const NOW: u64 = 1_750_000_000;
const ADMISSION_EXPIRES_AT: u64 = 1_890_000_000;
const WINDOW_EXPIRES_AT: u64 = 1_900_000_000;
const PRICE_UNITS: u64 = 300;

// ---------------------------------------------------------------------------
// Encoding and digest helpers
// ---------------------------------------------------------------------------

fn base64_standard(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

fn canonical_text<T: serde::Serialize>(value: &T) -> String {
    let bytes = canonical_json_bytes(value).test_expect("canonical bytes");
    String::from_utf8(bytes).test_expect("canonical utf8")
}

fn digest_of<T: serde::Serialize>(value: &T) -> String {
    sha256_hex(&canonical_json_bytes(value).test_expect("canonical bytes"))
}

fn statement<T: SignedExportPayload + Clone>(envelope: &SignedExportEnvelope<T>) -> SignedBodyRef {
    envelope
        .body_ref()
        .test_expect("signed statement reference")
}

/// Canonical but deliberately malformed input for member decoding controls.
fn opaque_member(tag: &str) -> String {
    canonical_text(&serde_json::json!({ "member": tag }))
}

fn hex64(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

fn signer(role: AuthorityRole, key: &Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

fn subject(key: &Keypair) -> RoleSigner {
    signer(AuthorityRole::Subject, key)
}

fn deployment() -> PurchaseVerificationAuthorities {
    // All pins come from the fixture's independent deployment, before any
    // carrier is constructed. Pool and purchase record use distinct keys.
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, keypair(11).public_key()),
        (AuthorityRole::Subject, keypair(21).public_key()),
        (AuthorityRole::Subject, keypair(31).public_key()),
        (AuthorityRole::Subject, keypair(6).public_key()),
        (AuthorityRole::Subject, keypair(1).public_key()),
        (AuthorityRole::Subject, keypair(2).public_key()),
        (AuthorityRole::Subject, keypair(15).public_key()),
        (AuthorityRole::Subject, keypair(16).public_key()),
        (AuthorityRole::Capability, keypair(22).public_key()),
        (AuthorityRole::Capability, keypair(23).public_key()),
        (AuthorityRole::FindingPool, keypair(41).public_key()),
        (AuthorityRole::OperatorConfig, keypair(44).public_key()),
    ])
    .test_expect("disjoint deployment keys");
    PurchaseVerificationAuthorities {
        keys: Arc::new(keys),
        finding_issuer: keypair(11).public_key().id(),
        venue_authority: keypair(6).public_key().id(),
        venue_id: VENUE_ID.to_owned(),
        listing_signer: keypair(21).public_key().id(),
        governance_authority: keypair(1).public_key().id(),
        collateral_authority: keypair(2).public_key().id(),
        seller_capability: SellerCapabilityBinding {
            seller: keypair(21).public_key().id(),
            issuer: keypair(22).public_key().id(),
        },
        reservation_authority: key_policy(41, "reservation"),
        purchase_authority: key_policy(16, "purchase"),
    }
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Artifact builders
// ---------------------------------------------------------------------------

fn signed_finding(issuer: &Keypair, media_type: &str) -> Finding {
    let mut finding = Finding {
        schema: FINDING_SCHEMA_V1.to_string(),
        finding_id: String::new(),
        descriptor: FindingDescriptor {
            topic: "repo:backbay/chio#cognition-market-purchase".to_string(),
            context_sha256: hex64('a'),
            outcome_class: FindingOutcomeClass::VerifiedFix,
        },
        guarantee_class: FindingGuaranteeClass::DeterministicReplay,
        payload_sha256: hex64('b'),
        payload_media_type: media_type.to_string(),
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
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
        signature: String::new(),
    };
    finding.finding_id = compute_finding_id(&finding).test_expect("finding id");
    sign_finding(finding, &subject(issuer)).test_expect("sign finding")
}

fn signed_listing(operator: &Keypair, published_at: u64) -> SignedGenericListing {
    let body = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: LISTING_ID.to_string(),
        namespace: NAMESPACE.to_string(),
        published_at,
        expires_at: Some(WINDOW_EXPIRES_AT),
        status: GenericListingStatus::Active,
        namespace_ownership: GenericNamespaceOwnership {
            namespace: NAMESPACE.to_string(),
            owner_id: OPERATOR_ID.to_string(),
            owner_name: Some("Seller Operator".to_string()),
            registry_url: NAMESPACE.to_string(),
            signer: operator.public_key().id(),
            registered_at: 1,
            transferred_from_owner_id: None,
        },
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: SERVER_ID.to_string(),
            display_name: Some("Finding server".to_string()),
            metadata_url: Some(format!("{NAMESPACE}/finding")),
            resolution_url: None,
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: format!("artifact-{LISTING_ID}"),
            source_artifact_sha256: format!("sha-{LISTING_ID}"),
        },
        boundary: GenericListingBoundary::default(),
    };
    SignedGenericListing::sign(body, &subject(operator)).test_expect("sign listing")
}

struct PricingSpec<'a> {
    operator: &'a Keypair,
    listing_id: &'a str,
    capability_scope: &'a str,
    price_units: u64,
}

fn signed_pricing(spec: &PricingSpec<'_>) -> SignedListingPricingHint {
    SignedListingPricingHint::sign(
        ListingPricingHint {
            schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
            listing_id: spec.listing_id.to_string(),
            namespace: NAMESPACE.to_string(),
            provider_operator_id: OPERATOR_ID.to_string(),
            capability_scope: spec.capability_scope.to_string(),
            price_per_call: usd(spec.price_units),
            sla: ListingSla {
                max_latency_ms: 200,
                availability_bps: 9_995,
                throughput_rps: 100,
            },
            revocation_rate_bps: 5,
            recent_receipts_volume: 2_500,
            issued_at: ISSUED_AT,
            expires_at: WINDOW_EXPIRES_AT,
        },
        &subject(spec.operator),
    )
    .test_expect("sign pricing hint")
}

fn listing_entry(listing: &SignedGenericListing, pricing: &SignedListingPricingHint) -> Listing {
    Listing {
        rank: 1,
        listing: listing.clone(),
        pricing: pricing.clone(),
        publisher: GenericRegistryPublisher {
            role: GenericRegistryPublisherRole::Origin,
            operator_id: OPERATOR_ID.to_string(),
            operator_name: Some("Seller Operator".to_string()),
            registry_url: NAMESPACE.to_string(),
            upstream_registry_urls: Vec::new(),
        },
        freshness: GenericListingReplicaFreshness {
            state: GenericListingFreshnessState::Fresh,
            age_secs: 20,
            max_age_secs: 300,
            valid_until: WINDOW_EXPIRES_AT,
            generated_at: NOW,
        },
    }
}

struct AuthorizationSpec<'a> {
    issuer: &'a Keypair,
    seller: KeyId,
    finding_ref: SignedBodyRef,
    finding_id: &'a str,
    listing_id: &'a str,
    server_id: &'a str,
    tool_name: &'a str,
}

fn signed_authorization(spec: &AuthorizationSpec<'_>) -> SignedFindingSellerAuthorization {
    let mut authorization = FindingSellerAuthorization {
        schema: FINDING_SELLER_AUTHORIZATION_SCHEMA_V1.to_string(),
        authorization_id: String::new(),
        finding_id: spec.finding_id.to_string(),
        finding_artifact_ref: spec.finding_ref,
        listing_id: spec.listing_id.to_string(),
        issuer: spec.issuer.public_key().id(),
        seller: spec.seller,
        provider_server_id: spec.server_id.to_string(),
        provider_tool: spec.tool_name.to_string(),
        payee: FindingPayee::Beneficiary {
            destination: PAYOUT_DESTINATION.to_string(),
            currency: "USD".to_string(),
        },
        revocation_status_ref: "revocations/seller-auth".to_string(),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    authorization.authorization_id =
        compute_authorization_id(&authorization).test_expect("authorization id");
    SignedFindingSellerAuthorization::sign(authorization, &subject(spec.issuer))
        .test_expect("sign authorization")
}

fn key_policy(seed: u8, label: &str) -> FindingAuthorityKeyPolicy {
    FindingAuthorityKeyPolicy {
        authority_id: format!("authority-{label}"),
        key: keypair(seed).public_key().id(),
        key_epoch: 1,
        valid_from: ISSUED_AT,
        valid_until: WINDOW_EXPIRES_AT,
        rotation_policy_ref: "rotation-policy-v1".to_string(),
        revocation_status_ref: "revocations/finding-market".to_string(),
    }
}

fn fee_terminal(
    fee_schedule_ref: SignedBodyRef,
    event: FindingFeeEvent,
    units: u64,
    fill: char,
) -> FindingFeeTerminalBinding {
    FindingFeeTerminalBinding {
        fee_schedule_ref,
        event,
        payer: OPERATOR_ID.to_string(),
        amount: usd(units),
        pool_principal_id: "pool:audit".to_string(),
        rail_destination: "rail:venue-ledger:audit-pool".to_string(),
        instruction_sha256: hex64(fill),
        observation_sha256: hex64('c'),
    }
}

fn signed_schedule(
    operator: &Keypair,
    requirement_units: u64,
    slashable: bool,
    currency: &str,
) -> SignedOpenMarketFeeSchedule {
    let request = OpenMarketFeeScheduleIssueRequest {
        scope: OpenMarketEconomicsScope {
            namespace: "https://registry.seller.example".to_string(),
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
        issued_at: Some(ISSUED_AT),
        expires_at: None,
        note: None,
    };
    let artifact = build_open_market_fee_schedule_artifact(
        "https://registry.seller.example",
        None,
        &request,
        ISSUED_AT,
    )
    .test_expect("build fee schedule");
    SignedOpenMarketFeeSchedule::sign(artifact, &signer(AuthorityRole::OperatorConfig, operator))
        .test_expect("sign fee schedule")
}

fn resource_caps() -> FindingResourceCaps {
    FindingResourceCaps {
        max_recipe_bytes: 262_144,
        max_evidence_receipts: 64,
        max_runtime_secs: 900,
        max_memory_bytes: 2_147_483_648,
    }
}

fn signed_profile() -> SignedFindingChallengeVerifierProfile {
    let profile = FindingChallengeVerifierProfile {
        schema: FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1.to_string(),
        profile_id: String::new(),
        governance_authority: keypair(1).public_key().id(),
        operator: "venue-operator".to_string(),
        receipt_signers: vec![
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Production,
                policy: key_policy(121, "production"),
            },
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Delivery,
                policy: key_policy(12, "delivery"),
            },
            FindingReceiptSignerRole {
                role: FindingReceiptRole::Replay,
                policy: key_policy(13, "replay"),
            },
        ],
        checkpoint_logs: vec![FindingCheckpointLogPolicy {
            log_id: finding_checkpoint_log_id(&keypair(14).public_key().id()),
            signer: key_policy(14, "checkpoint"),
        }],
        bbs_projection_issuer: FindingBbsIssuerPolicy {
            issuer_fingerprint: "bbs-issuer-fp".to_string(),
            key_hex: hex64('d'),
            registry_ref: "registry/bbs-issuers".to_string(),
            key_epoch: 1,
            valid_from: ISSUED_AT,
            valid_until: WINDOW_EXPIRES_AT,
            revocation_status_ref: "revocations/bbs".to_string(),
        },
        allowed_runner_manifests: vec![hex64('d')],
        required_receipt_semantics: "chio.mediated_spend.v1".to_string(),
        resolver_policy_ref: "resolver-policy-v1".to_string(),
        retention_policy_ref: "retention-forever-v1".to_string(),
        resource_caps: resource_caps(),
        predicate_engine: "chio-replay-v1".to_string(),
        allowed_predicates: vec![FindingPredicate::BaselineFailsCandidatePassesV1],
        required_facets: vec![
            FindingFacetKind::ArtifactIntegrity,
            FindingFacetKind::ReceiptAuthenticity,
            FindingFacetKind::CheckpointMembership,
            FindingFacetKind::BondBacking,
            FindingFacetKind::GuaranteeConsistency,
        ],
        verifier_report_signer: key_policy(15, "verifier-report"),
        reservation_authority: key_policy(41, "reservation"),
        purchase_authority: key_policy(16, "purchase"),
        failed_delivery_authority: key_policy(17, "failed-delivery"),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    };
    sign_profile(profile)
}

fn sign_profile(
    mut profile: FindingChallengeVerifierProfile,
) -> SignedFindingChallengeVerifierProfile {
    profile.profile_id = compute_profile_id(&profile).test_expect("profile id");
    profile.validate().test_expect("profile");
    SignedFindingChallengeVerifierProfile::sign(profile, &subject(&keypair(1)))
        .test_expect("sign profile")
}

fn sign_terms(mut body: FindingMarketTerms) -> SignedFindingMarketTerms {
    body.terms_id = compute_terms_id(&body).test_expect("market terms id");
    body.validate().test_expect("terms");
    SignedFindingMarketTerms::sign(body, &subject(&keypair(21))).test_expect("sign terms")
}

fn sign_backing(mut body: FindingBondBacking) -> SignedFindingBondBacking {
    body.allocation_id = compute_allocation_id(&body).test_expect("allocation id");
    body.validate().test_expect("backing");
    SignedFindingBondBacking::sign(body, &subject(&keypair(2))).test_expect("sign backing")
}

fn sign_report(mut body: FindingVerifierReport) -> SignedFindingVerifierReport {
    body.report_id = compute_report_id(&body).test_expect("report id");
    body.validate().test_expect("report");
    SignedFindingVerifierReport::sign(body, &subject(&keypair(15))).test_expect("sign report")
}

#[derive(Clone)]
struct Evidence {
    profile: SignedFindingChallengeVerifierProfile,
    terms: SignedFindingMarketTerms,
    backing: SignedFindingBondBacking,
    report: SignedFindingVerifierReport,
}

fn evidence(
    finding: &Finding,
    finding_ref: SignedBodyRef,
    sale: &SignedFindingSellerAuthorization,
    schedule: &SignedOpenMarketFeeSchedule,
) -> Evidence {
    let profile = signed_profile();
    let terms = sign_terms(FindingMarketTerms {
        schema: FINDING_MARKET_TERMS_SCHEMA_V1.into(),
        terms_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: finding_ref,
        listing_id: LISTING_ID.into(),
        seller: sale.body.seller,
        backing_requirement: FindingBackingRequirement {
            base_finding_stake: usd(50),
            maximum_sale_exposure: usd(450),
            collateral_policy: "venue_ledger_exclusive_v1".into(),
        },
        filing_window_secs: 86_400,
        claim_window_secs: 604_800,
        appeal_window_secs: 259_200,
        audit_epoch_length_secs: 2_592_000,
        audit_eligible: true,
        decision_rule_refs: vec!["decision/replay-v1".into()],
        verifier_profile_ref: statement(&profile),
        challenge_bond_limits: vec![FindingChallengeBondLimit {
            guarantee_class: FindingGuaranteeClass::DeterministicReplay,
            min_bond: usd(10),
            max_bond: usd(100),
        }],
        payout_policy: "pro_rata_capped_v1".into(),
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    });
    let backing = sign_backing(FindingBondBacking {
        schema: FINDING_BOND_BACKING_SCHEMA_V1.into(),
        allocation_id: String::new(),
        collateral_authority: keypair(2).public_key().id(),
        seller: sale.body.seller,
        authorization_ref: statement(sale),
        finding_id: finding.finding_id.clone(),
        listing_id: LISTING_ID.into(),
        terms_ref: statement(&terms),
        profile_ref: statement(&profile),
        fee_requirement_sha256: digest_of(
            schedule
                .body
                .bond_requirements
                .first()
                .test_expect("listing requirement"),
        ),
        fee_schedule_ref: statement(schedule),
        bond_class: FindingBondClass::Listing,
        locked_amount: usd(500),
        maximum_sale_exposure: usd(450),
        claim_horizon_secs: 604_800,
        audit_horizon_secs: 2_592_000,
        appeal_horizon_secs: 259_200,
        settlement_buffer_secs: 86_400,
        vault: FindingCollateralVault::VenueLedger {
            ledger_account: "vault:finding-collateral".into(),
            operator_epoch: 1,
        },
        issued_at: ISSUED_AT,
        expires_at: WINDOW_EXPIRES_AT,
    });
    let report = sign_report(FindingVerifierReport {
        schema: FINDING_VERIFIER_REPORT_SCHEMA_V1.into(),
        report_id: String::new(),
        finding_id: finding.finding_id.clone(),
        finding_artifact_ref: finding_ref,
        verifier_profile_id: profile.body.profile_id.clone(),
        verifier_profile_ref: statement(&profile),
        verifier_implementation_id: "chio-finding-verifier/0.1".into(),
        resolved_evidence_bundle_sha256: hex64('8'),
        replay_recipe_input_sha256: None,
        status_proof_input_sha256: None,
        finding_delivery_receipt_id: None,
        finding_delivery: None,
        trust_root_snapshot_sha256: hex64('6'),
        resolver_policy_sha256: hex64('5'),
        trusted_time_input_sha256: hex64('4'),
        facets: FindingFacetKind::ALL
            .into_iter()
            .map(|facet| FindingFacetResult {
                facet,
                outcome: if facet == FindingFacetKind::StatusLiveness {
                    FindingFacetOutcome::Unavailable
                } else {
                    FindingFacetOutcome::Verified
                },
                reason: "fixture observation under the verified profile".into(),
                evidence_refs: vec![],
            })
            .collect(),
        backing_allocation_id: Some(backing.body.allocation_id.clone()),
        verifier_authority: keypair(15).public_key().id(),
        verifier_key_epoch: 1,
        evaluation_time: NOW,
    });
    Evidence {
        profile,
        terms,
        backing,
        report,
    }
}

fn signed_admission(
    signer: &Keypair,
    sale: &SignedFindingSellerAuthorization,
    listing: &SignedGenericListing,
    pricing: &SignedListingPricingHint,
    evidence: &Evidence,
    status_feed_operator_ref: &str,
) -> SignedFindingAdmission {
    let fee_schedule_ref = evidence.backing.body.fee_schedule_ref;
    let mut admission = FindingAdmission {
        schema: FINDING_ADMISSION_SCHEMA_V1.to_string(),
        admission_id: String::new(),
        venue: signer.public_key().id(),
        venue_id: VENUE_ID.to_string(),
        finding_id: sale.body.finding_id.clone(),
        finding_artifact_ref: sale.body.finding_artifact_ref,
        seller_authorization_ref: statement(sale),
        listing_id: sale.body.listing_id.clone(),
        listing_ref: statement(listing),
        server_id: SERVER_ID.to_string(),
        metadata_url: format!("{NAMESPACE}/finding"),
        pricing_hint_ref: statement(pricing),
        capability_scope: format!("finding:{}", sale.body.finding_id),
        publisher_operator_id: OPERATOR_ID.to_string(),
        payee_destination: PAYOUT_DESTINATION.to_string(),
        fee_schedule_ref,
        verifier_report_id: evidence.report.body.report_id.clone(),
        verifier_report_ref: statement(&evidence.report),
        terms_ref: statement(&evidence.terms),
        profile_ref: statement(&evidence.profile),
        fee_terminals: vec![
            fee_terminal(fee_schedule_ref, FindingFeeEvent::Publication, 5, '9'),
            fee_terminal(
                fee_schedule_ref,
                FindingFeeEvent::ParticipationEpoch { epoch_index: 0 },
                3,
                'b',
            ),
        ],
        backing_allocation_id: evidence.backing.body.allocation_id.clone(),
        backing_ref: statement(&evidence.backing),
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
        status_feed_operator_ref: status_feed_operator_ref.to_string(),
        reservation_authority: key_policy(41, "reservation"),
        purchase_authority: key_policy(16, "purchase"),
        failed_delivery_authority: key_policy(17, "failed-delivery"),
        issued_at: NOW,
        expires_at: ADMISSION_EXPIRES_AT,
    };
    admission.admission_id = compute_admission_id(&admission).test_expect("admission id");
    admission.validate().test_expect("admission");
    SignedFindingAdmission::sign(admission, &subject(signer)).test_expect("sign admission")
}

// ---------------------------------------------------------------------------
// The buyer handshake
// ---------------------------------------------------------------------------

struct BidSpec<'a> {
    listing_id: &'a str,
    server_id: &'a str,
    tool_name: &'a str,
    capability_scope: &'a str,
    max_invocations: Option<u32>,
}

fn bid_request_body(spec: &BidSpec<'_>) -> BidRequest {
    BidRequest {
        schema: BID_REQUEST_SCHEMA.to_string(),
        agent_id: AGENT_ID.to_string(),
        payout_destination: Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        listing_id: spec.listing_id.to_string(),
        max_price_per_call: usd(PRICE_UNITS),
        window_seconds: 3_600,
        requested_scope: RequestedScope {
            server_id: spec.server_id.to_string(),
            tool_name: spec.tool_name.to_string(),
            max_invocations: spec.max_invocations,
            capability_scope_prefix: spec.capability_scope.to_string(),
        },
        issued_at: NOW,
    }
}

fn accepted_bid_body(ask: &SignedAskResponse, ask_digest: &str) -> AcceptedBid {
    AcceptedBid {
        schema: ACCEPTED_BID_SCHEMA.to_string(),
        listing_id: ask.body.listing_id.clone(),
        agent_id: ask.body.agent_id.clone(),
        bid_digest: ask.body.bid_digest,
        ask_digest: ask_digest.to_string(),
        bid_receipt_id: RESERVATION_ID.to_string(),
        quoted_price: ask.body.quoted_price.clone(),
        accepted_at: NOW + 60,
        token_id: ask.body.token_offer.id.clone(),
        token_subject: ask.body.token_offer.subject,
        token_expires_at: ask.body.token_offer.expires_at,
    }
}

fn reservation_body(ask: &SignedAskResponse, ask_digest: &str) -> ReservationReceipt {
    ReservationReceipt {
        schema: RESERVATION_RECEIPT_SCHEMA.to_string(),
        receipt_id: RESERVATION_ID.to_string(),
        agent_id: ask.body.agent_id.clone(),
        listing_id: ask.body.listing_id.clone(),
        ask_digest: ask_digest.to_string(),
        reserved_amount: ask.body.quoted_price.clone(),
    }
}

struct Handshake {
    bid_request: SignedBidRequest,
    ask: SignedAskResponse,
    accepted: SignedAcceptedBid,
    reservation: SignedReservationReceipt,
    capability: CapabilityToken,
}

/// Mint the ask through the marketplace. Sign the existing v1 statements
/// directly for verifier tests. The opaque legacy ask string has no authority.
fn handshake(
    entry: &Listing,
    operator: &Keypair,
    agent: &Keypair,
    reservation_signer: &Keypair,
    finding: &Finding,
    spec: &BidSpec<'_>,
) -> Handshake {
    let bid_request = SignedBidRequest::sign(bid_request_body(spec), &subject(agent))
        .test_expect("sign bid request");
    let capability_key = keypair(22);
    let side_keys = KeySet::from_untrusted_keys([operator.public_key(), agent.public_key()])
        .test_expect("buyer and listing keys");
    let ask = bid(
        &bid_request,
        BidMintContext {
            listing: entry,
            issuer: &signer(AuthorityRole::Capability, &capability_key),
            issuer_id: capability_key.public_key().id(),
            listing_signer: operator.public_key().id(),
            agent_subject: agent.public_key().id(),
            side_keys: &side_keys,
            token_id: TOKEN_ID.to_string(),
            now: NOW,
            grant_constraints: vec![
                Constraint::OutputDigestSha256(finding.payload_sha256.clone()),
                Constraint::RequireFindingPurchase(Box::new(FindingPurchaseMarkerV1 {
                    finding_id: finding.finding_id.clone(),
                    listing_id: LISTING_ID.into(),
                    settlement: FindingSettlementSelector::LocalReversibleHold,
                })),
            ],
            dpop_required: Some(true),
        },
    )
    .test_expect("mint ask");
    let ask_digest = hex64('e');
    let accepted = SignedAcceptedBid::sign(accepted_bid_body(&ask, &ask_digest), &subject(agent))
        .test_expect("sign accepted bid");
    let reservation = SignedReservationReceipt::sign(
        reservation_body(&ask, &ask_digest),
        &signer(AuthorityRole::FindingPool, reservation_signer),
    )
    .test_expect("sign reservation receipt");
    let capability = ask.body.token_offer.clone();
    Handshake {
        bid_request,
        ask,
        accepted,
        reservation,
        capability,
    }
}

// ---------------------------------------------------------------------------
// The whole presentation, plus the knobs a case moves
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Web {
    issuer: Keypair,
    operator: Keypair,
    agent: Keypair,
    venue_signer: Keypair,
    reservation_signer: Keypair,

    authorities: PurchaseVerificationAuthorities,
    caller_subject: KeyId,

    marker_finding_id: String,
    marker_listing_id: String,
    expected_output_digest: String,
    server_id: String,
    tool_name: String,
    arguments: serde_json::Value,

    admission_venue: KeyId,
    admission_venue_id: String,
    admission_finding_id: String,
    admission_listing_id: String,
    admission_status_feed_operator_ref: String,

    finding: Finding,
    listing: SignedGenericListing,
    pricing: SignedListingPricingHint,
    authorization: SignedFindingSellerAuthorization,
    evidence: Evidence,
    admission: SignedFindingAdmission,
    bid_request: SignedBidRequest,
    ask: SignedAskResponse,
    accepted: SignedAcceptedBid,
    reservation: SignedReservationReceipt,
    capability: CapabilityToken,
}

fn base_web() -> Web {
    // Expensive signatures are shared immutably. Each case mutates a private copy.
    static BASE: std::sync::OnceLock<Web> = std::sync::OnceLock::new();
    BASE.get_or_init(build_web).clone()
}

fn build_web() -> Web {
    let authorities = deployment();
    let issuer = keypair(11);
    let operator = keypair(21);
    let agent = keypair(31);
    let venue_signer = keypair(6);
    let reservation_signer = keypair(41);

    let finding = signed_finding(&issuer, MEDIA_TYPE);
    let finding_ref = verify_finding(
        &finding,
        &authorities.finding_issuer,
        authorities.keys.as_ref(),
    )
    .test_expect("enrolled finding issuer");
    let scope = format!("finding:{}", finding.finding_id);
    let listing = signed_listing(&operator, ISSUED_AT);
    let pricing = signed_pricing(&PricingSpec {
        operator: &operator,
        listing_id: LISTING_ID,
        capability_scope: &scope,
        price_units: PRICE_UNITS,
    });
    let authorization = signed_authorization(&AuthorizationSpec {
        issuer: &issuer,
        seller: operator.public_key().id(),
        finding_ref,
        finding_id: &finding.finding_id,
        listing_id: LISTING_ID,
        server_id: SERVER_ID,
        tool_name: TOOL_NAME,
    });
    let schedule = signed_schedule(&keypair(44), 500, true, "USD");
    schedule
        .clone()
        .verify(authorities.keys.as_ref())
        .test_expect("operator fee schedule");
    let evidence = evidence(&finding, finding_ref, &authorization, &schedule);
    let admission = signed_admission(
        &venue_signer,
        &authorization,
        &listing,
        &pricing,
        &evidence,
        &finding.status_feed_ref,
    );

    let entry = listing_entry(&listing, &pricing);
    let handshake = handshake(
        &entry,
        &operator,
        &agent,
        &reservation_signer,
        &finding,
        &BidSpec {
            listing_id: LISTING_ID,
            server_id: SERVER_ID,
            tool_name: TOOL_NAME,
            capability_scope: &scope,
            max_invocations: Some(1),
        },
    );

    Web {
        authorities,
        caller_subject: agent.public_key().id(),
        marker_finding_id: finding.finding_id.clone(),
        marker_listing_id: LISTING_ID.to_string(),
        expected_output_digest: finding.payload_sha256.clone(),
        server_id: SERVER_ID.to_string(),
        tool_name: TOOL_NAME.to_string(),
        arguments: serde_json::json!({ "finding_id": finding.finding_id }),
        admission_venue: venue_signer.public_key().id(),
        admission_venue_id: VENUE_ID.to_string(),
        admission_finding_id: finding.finding_id.clone(),
        admission_listing_id: LISTING_ID.to_string(),
        admission_status_feed_operator_ref: finding.status_feed_ref.clone(),
        issuer,
        operator,
        agent,
        venue_signer,
        reservation_signer,
        finding,
        listing,
        pricing,
        authorization,
        evidence,
        admission,
        bid_request: handshake.bid_request,
        ask: handshake.ask,
        accepted: handshake.accepted,
        reservation: handshake.reservation,
        capability: handshake.capability,
    }
}

impl Web {
    fn scope(&self) -> String {
        format!("finding:{}", self.finding.finding_id)
    }

    fn context(&self) -> FindingPurchaseContext {
        FindingPurchaseContext {
            schema: PURCHASE_CONTEXT_SCHEMA.to_string(),
            finding_json: canonical_text(&self.finding),
            listing_envelope_json: canonical_text(&self.listing),
            pricing_hint_envelope_json: canonical_text(&self.pricing),
            venue_admission_envelope_json: canonical_text(&self.admission),
            market_terms_envelope_json: canonical_text(&self.evidence.terms),
            seller_authorization_envelope_json: canonical_text(&self.authorization),
            verifier_profile_envelope_json: canonical_text(&self.evidence.profile),
            seller_backing_envelope_json: canonical_text(&self.evidence.backing),
            verifier_report_envelope_json: canonical_text(&self.evidence.report),
            bid_request_envelope_json: canonical_text(&self.bid_request),
            ask_response_envelope_json: canonical_text(&self.ask),
            accepted_bid_envelope_json: canonical_text(&self.accepted),
            reservation_receipt_envelope_json: canonical_text(&self.reservation),
            reservation_store_key: RESERVATION_STORE_KEY.to_string(),
            token_offer_json: canonical_text(&self.ask.body.token_offer),
        }
    }

    /// Re-sign the venue statement after changing a typed original. A
    /// negative test can bind a modified body without making its signature valid.
    fn rebind_admission(&self, context: &mut FindingPurchaseContext) {
        let mut body = self.admission.body.clone();
        body.venue = self.admission_venue;
        body.venue_id.clone_from(&self.admission_venue_id);
        body.finding_id.clone_from(&self.admission_finding_id);
        body.listing_id.clone_from(&self.admission_listing_id);
        body.capability_scope = format!("finding:{}", body.finding_id);
        body.status_feed_operator_ref
            .clone_from(&self.admission_status_feed_operator_ref);
        body.listing_ref = statement(&self.listing);
        body.pricing_hint_ref = statement(&self.pricing);
        body.seller_authorization_ref = statement(&self.authorization);
        body.admission_id = compute_admission_id(&body).test_expect("recomputed admission id");
        let admission = SignedFindingAdmission::sign(body, &subject(&self.venue_signer))
            .test_expect("reissue admission");
        context.venue_admission_envelope_json = canonical_text(&admission);
    }

    fn verify_carrier(
        &self,
        carrier: &str,
    ) -> Result<PurchaseVerificationOutcome, PurchaseVerificationError> {
        verify_purchase_context_pure(
            &PurchaseVerificationInputs {
                marker_finding_id: &self.marker_finding_id,
                marker_listing_id: &self.marker_listing_id,
                expected_output_digest: &self.expected_output_digest,
                context_b64: carrier,
                caller_subject: self.caller_subject,
                capability: &self.capability,
                server_id: &self.server_id,
                tool_name: &self.tool_name,
                arguments: &self.arguments,
            },
            &self.authorities,
        )
    }

    fn verify_context(
        &self,
        context: &FindingPurchaseContext,
    ) -> Result<PurchaseVerificationOutcome, PurchaseVerificationError> {
        let carrier = base64_standard(&canonical_json_bytes(context).test_expect("carrier bytes"));
        self.verify_carrier(&carrier)
    }

    fn verify(&self) -> Result<PurchaseVerificationOutcome, PurchaseVerificationError> {
        self.verify_context(&self.context())
    }

    fn reject(&self) -> PurchaseVerificationError {
        self.verify().err().test_expect("purchase must fail closed")
    }

    fn reject_context(&self, context: &FindingPurchaseContext) -> PurchaseVerificationError {
        self.verify_context(context)
            .err()
            .test_expect("purchase must fail closed")
    }
}

// ---------------------------------------------------------------------------
// Case tables
//
// Every table pairs a label with the single change it applies, so a case
// that stops reaching its intended check names itself in the failure.
// ---------------------------------------------------------------------------

type ContextCase = (&'static str, fn(&mut FindingPurchaseContext));
type SubstitutionCase = (&'static str, fn(&Web, &mut FindingPurchaseContext));
type AuthorizationCase = (&'static str, fn(&Web) -> SignedFindingSellerAuthorization);
type AcceptedBidCase = (&'static str, fn(&mut AcceptedBid));
type CapabilityCase = (&'static str, fn(&mut CapabilityToken));
type ReservationCase = (&'static str, fn(&mut ReservationReceipt));

// ---------------------------------------------------------------------------
// The complete v1 presentation
// ---------------------------------------------------------------------------

#[test]
fn a_genuine_purchase_context_verifies_and_reports_its_bindings() {
    let web = base_web();
    let keys = web.authorities.keys.as_ref();
    let finding_ref = verify_finding(&web.finding, &web.authorities.finding_issuer, keys)
        .test_expect("original finding");
    let admission = web
        .admission
        .clone()
        .verify(keys)
        .test_expect("venue admission");
    let admitted = admission.body();
    assert_eq!(admitted.finding_artifact_ref, finding_ref);
    assert_eq!(admitted.finding_id, web.finding.finding_id);
    assert_eq!(admitted.listing_id, LISTING_ID);
    assert_eq!(
        admitted.reservation_authority,
        web.authorities.reservation_authority
    );
    assert_eq!(
        admitted.purchase_authority,
        web.authorities.purchase_authority
    );
    assert_ne!(
        admitted.reservation_authority.key,
        admitted.purchase_authority.key
    );
    assert_eq!(
        web.authorization.body.seller,
        web.operator.public_key().id()
    );
    macro_rules! bound {
        ($artifact:expr, $reference:expr) => {
            assert_eq!(
                $artifact
                    .clone()
                    .verify(keys)
                    .test_expect("authenticated constituent")
                    .body_ref(),
                $reference
            );
        };
    }
    bound!(web.listing, admitted.listing_ref);
    bound!(web.pricing, admitted.pricing_hint_ref);
    bound!(web.authorization, admitted.seller_authorization_ref);
    bound!(web.evidence.terms, admitted.terms_ref);
    bound!(web.evidence.backing, admitted.backing_ref);
    bound!(web.evidence.profile, admitted.profile_ref);
    bound!(web.evidence.report, admitted.verifier_report_ref);
    let bid = web
        .bid_request
        .clone()
        .verify(keys)
        .test_expect("buyer bid");
    let ask = web.ask.clone().verify(keys).test_expect("seller ask");
    let accepted = web
        .accepted
        .clone()
        .verify(keys)
        .test_expect("buyer acceptance statement");
    let reservation = web
        .reservation
        .clone()
        .verify(keys)
        .test_expect("pool reservation");
    assert_eq!(*bid.signer(), web.caller_subject);
    assert_eq!(*ask.signer(), web.authorities.seller_capability.issuer);
    assert_eq!(*accepted.signer(), web.caller_subject);
    assert_eq!(
        *reservation.signer(),
        web.authorities.reservation_authority.key
    );
    assert_eq!(ask.body().token_offer.subject, web.caller_subject);
    assert!(web
        .capability
        .verify_signature(&keypair(22).public_key())
        .test_expect("token original"));
    assert_eq!(ask.body().bid_digest, bid.body_ref());
    assert_eq!(accepted.body().bid_digest, bid.body_ref());
    assert_eq!(accepted.body().quoted_price, usd(PRICE_UNITS));
    assert_eq!(reservation.body().reserved_amount, usd(PRICE_UNITS));
    assert_eq!(reservation.body().receipt_id, RESERVATION_ID);
    assert_eq!(web.context().reservation_store_key, RESERVATION_STORE_KEY);
    assert_eq!(accepted.body_ref(), statement(&web.accepted));
    assert_eq!(admission.body_ref(), statement(&web.admission));
    assert_eq!(
        derive_purchase_intent_id(&reservation.body().receipt_id),
        sha256_hex(format!("chio.finding.purchase-intent.v1\0{RESERVATION_ID}").as_bytes())
    );
    assert_eq!(
        derive_payment_operation_id(&reservation.body().receipt_id),
        sha256_hex(format!("chio.finding.payment-operation.v1\0{RESERVATION_ID}").as_bytes())
    );
    // A verified buyer has no implied debit authority. Neither the opaque
    // ask string nor the signed status pointer supplies the missing evidence.
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::PurchaseEvidenceUnavailable
    );
}

// ---------------------------------------------------------------------------
// Carrier decode and bound failures
// ---------------------------------------------------------------------------

#[test]
fn carrier_decode_and_bound_failures_reject() {
    let web = base_web();
    let context = web.context();
    let bytes = canonical_json_bytes(&context).test_expect("carrier bytes");
    let carrier = base64_standard(&bytes);

    assert_eq!(
        web.verify_carrier("").err().test_expect("invalid carrier"),
        PurchaseVerificationError::Carrier(FindingError::SizeLimitExceeded(
            "purchase_context.encoded"
        )),
        "an empty presentation must not decode"
    );
    assert_eq!(
        web.verify_carrier(&"A".repeat(PURCHASE_CONTEXT_MAX_ENCODED_BYTES + 1))
            .err()
            .test_expect("invalid carrier"),
        PurchaseVerificationError::Carrier(FindingError::SizeLimitExceeded(
            "purchase_context.encoded"
        )),
        "the encoded bound is enforced before any decode work"
    );
    assert_eq!(
        web.verify_carrier("not base64 at all!!")
            .err()
            .test_expect("invalid carrier"),
        PurchaseVerificationError::Carrier(FindingError::InvalidField("purchase_context.encoded"))
    );
    assert_eq!(
        web.verify_carrier(&base64_standard(b"{}"))
            .err()
            .test_expect("invalid carrier"),
        PurchaseVerificationError::Carrier(FindingError::InvalidField("purchase_context"))
    );

    let pretty = serde_json::to_vec_pretty(&context).test_expect("pretty carrier");
    assert_eq!(
        web.verify_carrier(&base64_standard(&pretty))
            .err()
            .test_expect("invalid carrier"),
        PurchaseVerificationError::Carrier(FindingError::NonCanonicalBytes("purchase_context"))
    );

    let mut foreign_schema = context.clone();
    foreign_schema.schema = "chio.finding.purchase-context.v9".to_string();
    assert!(matches!(
        web.reject_context(&foreign_schema),
        PurchaseVerificationError::Carrier(FindingError::UnsupportedSchema(_))
    ));

    let mut non_canonical_member = context;
    non_canonical_member.finding_json = "{ \"schema\" : \"chio.finding.v1\" }".to_string();
    assert_eq!(
        web.reject_context(&non_canonical_member),
        PurchaseVerificationError::Carrier(FindingError::NonCanonicalBytes("finding_json"))
    );

    assert_eq!(
        web.verify_carrier(&carrier).err(),
        Some(PurchaseVerificationError::PurchaseEvidenceUnavailable)
    );
}

#[test]
fn a_member_that_is_not_its_artifact_rejects() {
    // Strict decoding precedes the signed-body comparison for each original.
    let direct: [ContextCase; 13] = [
        ("listing", |context| {
            context.listing_envelope_json = opaque_member("listing")
        }),
        ("pricing_hint", |context| {
            context.pricing_hint_envelope_json = opaque_member("pricing-hint")
        }),
        ("seller_authorization", |context| {
            context.seller_authorization_envelope_json = opaque_member("seller-authorization")
        }),
        ("market_terms", |context| {
            context.market_terms_envelope_json = opaque_member("market-terms")
        }),
        ("seller_backing", |context| {
            context.seller_backing_envelope_json = opaque_member("seller-backing")
        }),
        ("verifier_profile", |context| {
            context.verifier_profile_envelope_json = opaque_member("verifier-profile")
        }),
        ("verifier_report", |context| {
            context.verifier_report_envelope_json = opaque_member("verifier-report")
        }),
        ("finding_json", |context| {
            context.finding_json = opaque_member("finding");
        }),
        ("venue_admission", |context| {
            context.venue_admission_envelope_json = opaque_member("venue-admission");
        }),
        ("ask_response", |context| {
            context.ask_response_envelope_json = opaque_member("ask-response");
        }),
        ("bid_request", |context| {
            context.bid_request_envelope_json = opaque_member("bid-request");
        }),
        ("accepted_bid", |context| {
            context.accepted_bid_envelope_json = opaque_member("accepted-bid");
        }),
        ("reservation_receipt", |context| {
            context.reservation_receipt_envelope_json = opaque_member("reservation-receipt");
        }),
    ];
    for (member, mutate) in direct {
        let web = base_web();
        let mut context = web.context();
        mutate(&mut context);
        assert!(
            matches!(web.reject_context(&context),
            PurchaseVerificationError::MemberInput { member: actual, source }
            if actual == member && source.code() == "urn:chio:error:attest:signed-json-invalid-shape"),
            "member {member}"
        );
    }
}

// ---------------------------------------------------------------------------
// The signed finding anchor
// ---------------------------------------------------------------------------

#[test]
fn a_finding_that_fails_its_own_verification_rejects() {
    let mut web = base_web();
    web.finding.descriptor.topic = "repo:backbay/chio#substituted".to_string();
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::Finding(FindingError::FindingIdMismatch)
    );

    let mut web = base_web();
    web.finding.signature = hex64('0');
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::Finding(FindingError::SignatureInvalid)
    );
}

#[test]
fn a_finding_the_marker_did_not_name_rejects() {
    let mut web = base_web();
    web.marker_finding_id = hex64('9');
    assert_eq!(web.reject(), PurchaseVerificationError::MarkerMismatch);
}

#[test]
fn a_payload_commitment_that_is_not_the_grant_digest_rejects() {
    let mut web = base_web();
    web.expected_output_digest = hex64('9');
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::PayloadDigestMismatch
    );
}

#[test]
fn an_absent_reveal_media_type_never_reaches_the_media_guard() {
    // The media-type guard is defence in depth: the finding validator the
    // anchor step runs already refuses a blank advertised type, so the
    // rejection arrives from the finding rather than from the guard.
    let mut web = base_web();
    web.finding.payload_media_type = "   ".to_string();
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::Finding(FindingError::EmptyField("payload_media_type"))
    );
}

#[test]
fn request_arguments_naming_another_finding_reject() {
    let mut web = base_web();
    web.arguments = serde_json::json!({ "finding_id": hex64('9') });
    assert_eq!(web.reject(), PurchaseVerificationError::ArgumentMismatch);

    let mut web = base_web();
    web.arguments = serde_json::json!({ "listing_id": LISTING_ID });
    assert_eq!(web.reject(), PurchaseVerificationError::ArgumentMismatch);
}

// ---------------------------------------------------------------------------
// The venue admission
// ---------------------------------------------------------------------------

#[test]
fn a_bid_validly_signed_by_a_key_other_than_the_token_subject_rejects() {
    let mut web = base_web();
    let other = keypair(99);
    web.bid_request = SignedBidRequest::sign(web.bid_request.body.clone(), &subject(&other))
        .test_expect("re-sign bid under another key");
    let other_keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, other.public_key())])
        .test_expect("other enrollment");
    web.bid_request
        .clone()
        .verify(&other_keys)
        .test_expect("valid alternate signature");
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::SignerMismatch("bid_request")
    );
}

#[test]
fn an_admission_outside_the_pinned_venue_authority_rejects() {
    // The signer, the body venue, and the venue id are three independent
    // ways to present an admission this deployment never issued.
    let mut web = base_web();
    web.venue_signer = keypair(9);
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::Admission(FindingError::AuthorityMismatch("admission"))
    );

    let mut web = base_web();
    web.admission_venue = keypair(9).public_key().id();
    web.venue_signer = keypair(9);
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::Admission(FindingError::AuthorityMismatch("admission"))
    );

    let mut web = base_web();
    web.admission_venue_id = "venue-elsewhere".to_string();
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::Admission(FindingError::AuthorityMismatch("admission"))
    );
}

#[test]
fn an_admission_issued_for_another_sale_rejects() {
    let mut web = base_web();
    web.admission_finding_id = hex64('9');
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::MarkerMismatch
    );

    let mut web = base_web();
    web.admission_listing_id = "listing-elsewhere".to_string();
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::MarkerMismatch
    );
}

#[test]
fn admission_status_feed_must_match_the_signed_finding() {
    let mut web = base_web();
    web.admission_status_feed_operator_ref = "status-feed/elsewhere".to_string();
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::AdmissionBindingMismatch("status_feed")
    );
}

#[test]
fn every_envelope_the_admission_binds_is_bound_independently() {
    // A validly signed but unbound envelope is still the wrong envelope,
    // so each member is substituted on its own and must be named exactly.
    let substitutions: [SubstitutionCase; 7] = [
        ("listing", |web, context| {
            context.listing_envelope_json =
                canonical_text(&signed_listing(&web.operator, ISSUED_AT + 1));
        }),
        ("pricing_hint", |web, context| {
            context.pricing_hint_envelope_json = canonical_text(&signed_pricing(&PricingSpec {
                operator: &web.operator,
                listing_id: LISTING_ID,
                capability_scope: &web.scope(),
                price_units: PRICE_UNITS + 1,
            }));
        }),
        ("market_terms", |web, context| {
            let mut body = web.evidence.terms.body.clone();
            body.claim_window_secs += 1;
            context.market_terms_envelope_json = canonical_text(&sign_terms(body));
        }),
        ("seller_backing", |web, context| {
            let mut body = web.evidence.backing.body.clone();
            body.locked_amount.units += 1;
            context.seller_backing_envelope_json = canonical_text(&sign_backing(body));
        }),
        ("seller_authorization", |web, context| {
            context.seller_authorization_envelope_json =
                canonical_text(&signed_authorization(&AuthorizationSpec {
                    issuer: &web.issuer,
                    seller: web.operator.public_key().id(),
                    finding_ref: web.admission.body.finding_artifact_ref,
                    finding_id: &web.finding.finding_id,
                    listing_id: LISTING_ID,
                    server_id: SERVER_ID,
                    tool_name: "read_finding_v2",
                }));
        }),
        ("verifier_profile", |web, context| {
            let mut body = web.evidence.profile.body.clone();
            body.retention_policy_ref = "retention-v2".into();
            context.verifier_profile_envelope_json = canonical_text(&sign_profile(body));
        }),
        ("verifier_report", |web, context| {
            let mut body = web.evidence.report.body.clone();
            body.evaluation_time += 1;
            context.verifier_report_envelope_json = canonical_text(&sign_report(body));
        }),
    ];
    for (member, substitute) in substitutions {
        let web = base_web();
        let mut context = web.context();
        substitute(&web, &mut context);
        assert_eq!(
            web.reject_context(&context),
            PurchaseVerificationError::AdmissionBindingMismatch(member),
            "member {member}"
        );
    }
}

// ---------------------------------------------------------------------------
// Envelope signatures behind the admission bindings
// ---------------------------------------------------------------------------

#[test]
fn an_unverifiable_envelope_signature_rejects() {
    // Re-bind the admission to isolate each signature failure.
    let mut web = base_web();
    web.listing.body.published_at += 1;
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::EnvelopeSignature("listing")
    );

    let mut web = base_web();
    web.pricing.body.recent_receipts_volume += 1;
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::EnvelopeSignature("pricing_hint")
    );

    // The handshake envelopes carry no admission binding, so tampering
    // alone is enough to reach their signature checks.
    let mut web = base_web();
    web.ask.body.issued_at += 1;
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::EnvelopeSignature("ask_response")
    );

    let mut web = base_web();
    web.bid_request.body.window_seconds += 1;
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::EnvelopeSignature("bid_request")
    );

    let mut web = base_web();
    web.accepted.body.accepted_at += 1;
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::EnvelopeSignature("accepted_bid")
    );
}

#[test]
fn a_pricing_hint_scoped_elsewhere_rejects() {
    let mut web = base_web();
    web.pricing = signed_pricing(&PricingSpec {
        operator: &web.operator,
        listing_id: "listing-elsewhere",
        capability_scope: &web.scope(),
        price_units: PRICE_UNITS,
    });
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::HandshakeBinding("pricing_scope")
    );

    let mut web = base_web();
    web.pricing = signed_pricing(&PricingSpec {
        operator: &web.operator,
        listing_id: LISTING_ID,
        capability_scope: &format!("finding:{}", hex64('9')),
        price_units: PRICE_UNITS,
    });
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::HandshakeBinding("pricing_scope")
    );
}

// ---------------------------------------------------------------------------
// The seller authorization
// ---------------------------------------------------------------------------

#[test]
fn a_seller_authorization_that_fails_its_own_verification_rejects() {
    let mut web = base_web();
    web.authorization.body.revocation_status_ref = "revocations/elsewhere".to_string();
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::SellerAuthorization(FindingError::ArtifactIdMismatch(
            "authorization_id"
        ))
    );

    // An envelope signed by anyone other than its embedded issuer is not
    // an issuer authorization at all.
    let mut web = base_web();
    web.authorization = SignedFindingSellerAuthorization::sign(
        web.authorization.body.clone(),
        &subject(&keypair(9)),
    )
    .test_expect("sign authorization with an interloper");
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::SellerAuthorization(FindingError::AuthorityMismatch(
            "seller_authorization"
        ))
    );
}

#[test]
fn a_seller_authorization_that_does_not_cover_this_sale_rejects() {
    // Each covered surface is moved on its own so a dropped conjunct in
    // the scope check cannot hide behind another.
    let cases: [AuthorizationCase; 5] = [
        ("finding", |web| {
            signed_authorization(&AuthorizationSpec {
                issuer: &web.issuer,
                seller: web.operator.public_key().id(),
                finding_ref: web.admission.body.finding_artifact_ref,
                finding_id: &hex64('9'),
                listing_id: LISTING_ID,
                server_id: SERVER_ID,
                tool_name: TOOL_NAME,
            })
        }),
        ("listing", |web| {
            signed_authorization(&AuthorizationSpec {
                issuer: &web.issuer,
                seller: web.operator.public_key().id(),
                finding_ref: web.admission.body.finding_artifact_ref,
                finding_id: &web.finding.finding_id,
                listing_id: "listing-elsewhere",
                server_id: SERVER_ID,
                tool_name: TOOL_NAME,
            })
        }),
        ("issuer", |web| {
            signed_authorization(&AuthorizationSpec {
                issuer: &keypair(9),
                seller: web.operator.public_key().id(),
                finding_ref: web.admission.body.finding_artifact_ref,
                finding_id: &web.finding.finding_id,
                listing_id: LISTING_ID,
                server_id: SERVER_ID,
                tool_name: TOOL_NAME,
            })
        }),
        ("server", |web| {
            signed_authorization(&AuthorizationSpec {
                issuer: &web.issuer,
                seller: web.operator.public_key().id(),
                finding_ref: web.admission.body.finding_artifact_ref,
                finding_id: &web.finding.finding_id,
                listing_id: LISTING_ID,
                server_id: "finding-server.elsewhere.example",
                tool_name: TOOL_NAME,
            })
        }),
        ("tool", |web| {
            signed_authorization(&AuthorizationSpec {
                issuer: &web.issuer,
                seller: web.operator.public_key().id(),
                finding_ref: web.admission.body.finding_artifact_ref,
                finding_id: &web.finding.finding_id,
                listing_id: LISTING_ID,
                server_id: SERVER_ID,
                tool_name: "read_finding_v2",
            })
        }),
    ];
    for (surface, build) in cases {
        let mut web = base_web();
        web.authorization = build(&web);
        let mut context = web.context();
        web.rebind_admission(&mut context);
        let expected = if surface == "issuer" {
            PurchaseVerificationError::SellerAuthorization(FindingError::AuthorityMismatch(
                "seller_authorization",
            ))
        } else {
            PurchaseVerificationError::SellerAuthorizationScope
        };
        assert_eq!(web.reject_context(&context), expected, "surface {surface}");
    }
}

#[test]
fn a_token_issuer_no_one_authorized_rejects() {
    // The configured Capability signer has no designation for this other seller.
    let mut web = base_web();
    web.authorization = signed_authorization(&AuthorizationSpec {
        issuer: &web.issuer,
        seller: keypair(7).public_key().id(),
        finding_ref: web.admission.body.finding_artifact_ref,
        finding_id: &web.finding.finding_id,
        listing_id: LISTING_ID,
        server_id: SERVER_ID,
        tool_name: TOOL_NAME,
    });
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::UnauthorizedIssuer
    );
}

#[test]
fn an_ask_advertising_an_issuer_it_did_not_sign_with_rejects() {
    let mut web = base_web();
    // The outer signer is independently authorized for the seller, but
    // the token is still signed by the previously designated key.
    web.authorities.seller_capability.issuer = keypair(23).public_key().id();
    web.ask = SignedAskResponse::sign(
        web.ask.body.clone(),
        &signer(AuthorityRole::Capability, &keypair(23)),
    )
    .test_expect("re-sign ask with a different designated issuer");
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::HandshakeBinding("ask_issuer")
    );
}

// ---------------------------------------------------------------------------
// Bid, ask, and accepted-bid cross-binding
// ---------------------------------------------------------------------------

/// Reissue the whole handshake (bid, ask, accepted bid, reservation, and
/// the presented capability) around a bid that differs from the accepting
/// one in exactly one requested field.
fn web_with_requested_scope(tool_name: &str, max_invocations: Option<u32>) -> Web {
    let mut web = base_web();
    let scope = web.scope();
    let entry = listing_entry(&web.listing, &web.pricing);
    let reissued = handshake(
        &entry,
        &web.operator,
        &web.agent,
        &web.reservation_signer,
        &web.finding,
        &BidSpec {
            listing_id: LISTING_ID,
            server_id: SERVER_ID,
            tool_name,
            capability_scope: &scope,
            max_invocations,
        },
    );
    web.bid_request = reissued.bid_request;
    web.ask = reissued.ask;
    web.accepted = reissued.accepted;
    web.reservation = reissued.reservation;
    web.capability = reissued.capability;
    web
}

#[test]
fn a_bid_that_does_not_cross_bind_the_ask_rejects() {
    // A different validly signed bid has a different statement reference.
    let mut web = base_web();
    let mut body = web.bid_request.body.clone();
    body.issued_at -= 1;
    web.bid_request =
        SignedBidRequest::sign(body, &subject(&web.agent)).test_expect("re-sign bid request");
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::HandshakeBinding("bid_request")
    );

    // A reveal purchase is a single invocation; the whole handshake is
    // reissued so only the requested cardinality differs.
    let web = web_with_requested_scope(TOOL_NAME, Some(2));
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::HandshakeBinding("token_grant")
    );

    // A bid for a different tool than the reveal request names.
    let web = web_with_requested_scope("read_finding_preview", Some(1));
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::HandshakeBinding("token_grant")
    );
}

#[test]
fn a_bid_for_another_server_or_listing_rejects() {
    // Re-sign the ask and accepted bid over each changed bid reference.
    // The disagreement with the actual call is the only broken link.
    for target in ["server", "listing", "tool", "count"] {
        let mut web = base_web();
        let mut bid = web.bid_request.body.clone();
        match target {
            "server" => bid.requested_scope.server_id = "finding-server.elsewhere.example".into(),
            "listing" => bid.listing_id = "listing-elsewhere".into(),
            "tool" => bid.requested_scope.tool_name = "read_finding_preview".into(),
            _ => bid.requested_scope.max_invocations = Some(2),
        }
        web.bid_request = SignedBidRequest::sign(bid, &subject(&web.agent)).test_expect("bid");
        let mut ask = web.ask.body.clone();
        ask.bid_digest = statement(&web.bid_request);
        web.ask = SignedAskResponse::sign(ask, &signer(AuthorityRole::Capability, &keypair(22)))
            .test_expect("ask");
        let mut accepted = web.accepted.body.clone();
        accepted.bid_digest = statement(&web.bid_request);
        web.accepted =
            SignedAcceptedBid::sign(accepted, &subject(&web.agent)).test_expect("accepted bid");
        assert_eq!(
            web.reject(),
            PurchaseVerificationError::HandshakeBinding("bid_request"),
            "{target}"
        );
    }
}

#[test]
fn an_accepted_bid_that_does_not_cross_bind_the_ask_rejects() {
    let mutations: [AcceptedBidCase; 8] = [
        ("ask_digest", |body| body.ask_digest = hex64('9')),
        ("bid_digest", |body| {
            body.bid_digest = base_web().admission.body.listing_ref
        }),
        ("listing", |body| {
            body.listing_id = "listing-elsewhere".to_string();
        }),
        ("agent", |body| {
            body.agent_id = "buyer-agent-9".to_string();
        }),
        ("price", |body| body.quoted_price = usd(PRICE_UNITS + 1)),
        ("token_id", |body| {
            body.token_id = "finding-purchase-token-0002".to_string();
        }),
        ("token_subject", |body| {
            body.token_subject = keypair(9).public_key().id();
        }),
        ("token_expiry", |body| body.token_expires_at += 1),
    ];
    for (field, mutate) in mutations {
        let mut web = base_web();
        let mut body = web.accepted.body.clone();
        mutate(&mut body);
        web.accepted =
            SignedAcceptedBid::sign(body, &subject(&web.agent)).test_expect("re-sign accepted bid");
        let expected = if field == "ask_digest" {
            PurchaseVerificationError::ReservationBinding("ask_digest")
        } else {
            PurchaseVerificationError::HandshakeBinding("accepted_bid")
        };
        assert_eq!(web.reject(), expected, "field {field}");
    }

    // The acceptance must come from the token subject, not from anyone
    // else holding the same bytes.
    let mut web = base_web();
    web.accepted = SignedAcceptedBid::sign(web.accepted.body.clone(), &subject(&keypair(9)))
        .test_expect("re-sign accepted bid with an interloper");
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::SignerMismatch("accepted_bid")
    );
}

// ---------------------------------------------------------------------------
// The presented capability
// ---------------------------------------------------------------------------

#[test]
fn a_presented_capability_that_is_not_the_exact_offer_rejects() {
    // Byte identity, not field agreement: sharing an id, subject, or
    // expiry with the offer is never enough.
    let mutations: [CapabilityCase; 8] = [
        ("id", |token| {
            token.id = "finding-purchase-token-0002".to_string();
        }),
        ("issuer", |token| {
            token.issuer = keypair(9).public_key().id()
        }),
        ("subject", |token| {
            token.subject = keypair(9).public_key().id()
        }),
        ("issued_at", |token| token.issued_at -= 1),
        ("expires_at", |token| token.expires_at += 1),
        ("grant_tool", |token| {
            token
                .scope
                .grants
                .first_mut()
                .test_expect("purchase grant")
                .tool_name = "read_finding_preview".to_string();
        }),
        ("grant_invocations", |token| {
            token
                .scope
                .grants
                .first_mut()
                .test_expect("purchase grant")
                .max_invocations = Some(2);
        }),
        ("grant_dpop", |token| {
            token
                .scope
                .grants
                .first_mut()
                .test_expect("purchase grant")
                .dpop_required = Some(false);
        }),
    ];
    for (field, mutate) in mutations {
        let mut web = base_web();
        mutate(&mut web.capability);
        assert_eq!(
            web.reject(),
            PurchaseVerificationError::TokenByteMismatch,
            "field {field}"
        );
    }

    // The carried token text must be the same bytes as well; a carrier
    // that ships a different token than the ask embedded is refused even
    // when the presented capability is genuine.
    let web = base_web();
    let mut context = web.context();
    let mut carried = web.capability.clone();
    carried.id = "finding-purchase-token-0002".to_string();
    context.token_offer_json = canonical_text(&carried);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::TokenByteMismatch
    );
}

// ---------------------------------------------------------------------------
// The reservation receipt
// ---------------------------------------------------------------------------

#[test]
fn a_reservation_receipt_outside_the_pinned_authority_rejects() {
    let mut web = base_web();
    web.reservation = SignedReservationReceipt::sign(
        web.reservation.body.clone(),
        &signer(AuthorityRole::FindingPool, &keypair(9)),
    )
    .test_expect("re-sign reservation with an interloper");
    assert_eq!(web.reject(), PurchaseVerificationError::ReservationReceipt);

    let mut web = base_web();
    web.reservation.body.reserved_amount = usd(PRICE_UNITS + 1);
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::ReservationReceipt,
        "a tampered receipt body must fail the pinned-authority check"
    );
}

#[test]
fn a_reservation_that_does_not_bind_this_purchase_rejects() {
    let mutations: [ReservationCase; 5] = [
        ("agent", |body| {
            body.agent_id = "buyer-agent-9".to_string();
        }),
        ("listing", |body| {
            body.listing_id = "listing-elsewhere".to_string();
        }),
        ("ask_digest", |body| body.ask_digest = hex64('9')),
        ("receipt_id", |body| {
            body.receipt_id = "reservation-0002".to_string();
        }),
        ("amount", |body| {
            body.reserved_amount = usd(PRICE_UNITS + 1);
        }),
    ];
    for (member, mutate) in mutations {
        let mut web = base_web();
        let mut body = web.reservation.body.clone();
        mutate(&mut body);
        web.reservation = SignedReservationReceipt::sign(
            body,
            &signer(AuthorityRole::FindingPool, &web.reservation_signer),
        )
        .test_expect("re-sign reservation receipt");
        assert_eq!(
            web.reject(),
            PurchaseVerificationError::ReservationBinding(member),
            "member {member}"
        );
    }
}

#[test]
fn deployment_policies_must_match_the_verified_venue_and_profile() {
    let mut reservation_epoch = base_web();
    reservation_epoch
        .authorities
        .reservation_authority
        .key_epoch += 1;
    assert_eq!(
        reservation_epoch.reject(),
        PurchaseVerificationError::PurchaseAuthorityMismatch
    );

    let mut record_status = base_web();
    record_status
        .authorities
        .purchase_authority
        .revocation_status_ref = "another-status-source".into();
    assert_eq!(
        record_status.reject(),
        PurchaseVerificationError::PurchaseAuthorityMismatch
    );

    let mut substituted = base_web();
    substituted.authorities.reservation_authority.key =
        substituted.authorities.purchase_authority.key;
    assert_eq!(
        substituted.reject(),
        PurchaseVerificationError::PurchaseAuthorityMismatch
    );

    // Even agreement between a newly signed venue and local configuration
    // cannot supersede a different policy in the signed verifier profile.
    let mut web = base_web();
    web.authorities.purchase_authority.key_epoch += 1;
    web.admission.body.purchase_authority = web.authorities.purchase_authority.clone();
    let mut context = web.context();
    web.rebind_admission(&mut context);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::PurchaseAuthorityMismatch
    );
}

#[test]
fn a_signature_change_cannot_hide_behind_an_unchanged_statement_reference() {
    let web = base_web();
    let mut context = web.context();
    let mut report = web.evidence.report.clone();
    report.signature = web.evidence.terms.signature.clone();
    assert_eq!(statement(&report), web.admission.body.verifier_report_ref);
    context.verifier_report_envelope_json = canonical_text(&report);
    assert_eq!(
        web.reject_context(&context),
        PurchaseVerificationError::EnvelopeSignature("verifier_report")
    );
}

#[test]
fn agreeing_legacy_ask_strings_never_supply_status_or_consent() {
    let mut web = base_web();
    let mut accepted = web.accepted.body.clone();
    let mut reservation = web.reservation.body.clone();
    accepted.ask_digest = hex64('a');
    reservation.ask_digest.clone_from(&accepted.ask_digest);
    web.accepted =
        SignedAcceptedBid::sign(accepted, &subject(&web.agent)).test_expect("buyer statement");
    web.reservation = SignedReservationReceipt::sign(
        reservation,
        &signer(AuthorityRole::FindingPool, &web.reservation_signer),
    )
    .test_expect("reservation");
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::PurchaseEvidenceUnavailable
    );
    web.caller_subject = web.operator.public_key().id();
    assert_eq!(
        web.reject(),
        PurchaseVerificationError::HandshakeBinding("buyer")
    );
}
