//! Coverage for the parts of a cognition-market purchase that ride the
//! generic marketplace path: a finding listing clears the real `bid()`
//! flow under the colon-segment scope convention, the bid shape needs no
//! finding-specific fields, and the buyer-local bid ceiling is
//! deterministic and budget-capped.
//!
//! The admission-gated and delivery-committed mint paths are covered by
//! `tests/finding_admission.rs`. The purchase-context verifier is covered
//! by `tests/purchase_verification.rs`. A generic bid and token grant no
//! authority to reserve funds or settle the purchase.
//!
//! `docs/adr/ADR-0017-cognition-market-finding-artifacts.md` describes the
//! artifact family these tests buy against.

use chio_finding::{
    compute_finding_id, sign_finding, verify_finding, Finding, FindingDescriptor,
    FindingEvidenceClass, FindingGuaranteeClass, FindingOutcomeClass, FINDING_SCHEMA_V1,
};
use chio_open_market::{
    bidding::{
        bid, BidMintContext, BidRequest, BiddingError, RequestedScope, SignedBidRequest,
        ASK_RESPONSE_SCHEMA, BID_REQUEST_SCHEMA,
    },
    capability::scope::MonetaryAmount,
    crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, PublicKey, RoleSigner, Signer},
    finding_bid_policy::{
        finding_bid_ceiling, BuyerFindingEstimate, FindingBidCeilingInput, FindingBidCeilingPolicy,
        BUYER_METERING_HISTORY_V1,
    },
    listing::{
        GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
        GenericListingCompatibilityReference, GenericListingFreshnessState,
        GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
        GenericNamespaceOwnership, GenericRegistryPublisher, GenericRegistryPublisherRole, Listing,
        ListingPricingHint, ListingSla, SignedGenericListing, SignedListingPricingHint,
        GENERIC_LISTING_ARTIFACT_SCHEMA, LISTING_PRICING_HINT_SCHEMA,
    },
};

use chio_test_support::prelude::*;
use std::sync::Arc;

const FINDING_SERVER_ID: &str = "finding-server.seller.example";
const FINDING_LISTING_ID: &str = "listing-finding-bid-path-0001";

fn hex64(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

/// Colon-segment scope for one finding, per the real marketplace
/// semantics: `capability_scope_covers` splits on `:` and requires the
/// advertised scope to be a segment-prefix of the requested one.
fn finding_scope(finding: &Finding) -> String {
    format!("finding:{}", finding.finding_id)
}

fn finding_bid_basis(estimate_units: &str) -> FindingBidCeilingInput {
    FindingBidCeilingInput {
        estimate: BuyerFindingEstimate {
            units: estimate_units.to_string(),
            currency: "USD".to_string(),
            provenance: BUYER_METERING_HISTORY_V1.to_string(),
            source_sha256: hex64('9'),
            context_sha256: hex64('8'),
            replay_recipe_sha256: hex64('7'),
            observed_at_unix_ms: "1000".to_string(),
            valid_until_unix_ms: "2000".to_string(),
        },
        policy: FindingBidCeilingPolicy {
            budget_remaining_units: "10000".to_string(),
            currency: "USD".to_string(),
            would_have_run_bps: "6000".to_string(),
            sibling_redundancy_bps: "2500".to_string(),
            guarantee_class_bps: "10000".to_string(),
        },
        expected_source_sha256: hex64('9'),
        expected_context_sha256: hex64('8'),
        expected_replay_recipe_sha256: hex64('7'),
        now_unix_ms: "1100".to_string(),
    }
}

fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn key(signer: &RoleSigner) -> PublicKey {
    signer.public_key().test_expect("test key")
}

struct Market {
    producer: RoleSigner,
    operator: RoleSigner,
    buyer: RoleSigner,
    issuer: RoleSigner,
    keys: DisjointRoleKeys,
    side_keys: KeySet,
}

impl Market {
    fn new() -> Self {
        let producer = signer(AuthorityRole::Subject);
        let operator = signer(AuthorityRole::Subject);
        let buyer = signer(AuthorityRole::Subject);
        let issuer = signer(AuthorityRole::Capability);
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, key(&producer)),
            (AuthorityRole::Subject, key(&operator)),
            (AuthorityRole::Subject, key(&buyer)),
            (AuthorityRole::Capability, key(&issuer)),
        ])
        .test_expect("provision identities");
        let side_keys = KeySet::from_untrusted_keys([key(&buyer), key(&operator), key(&issuer)])
            .test_expect("key table");
        Self {
            producer,
            operator,
            buyer,
            issuer,
            keys,
            side_keys,
        }
    }

    fn finding(&self) -> Finding {
        let finding = sealed_negative_result(&self.producer);
        verify_finding(&finding, &key(&self.producer).id(), &self.keys)
            .test_expect("verify the issued finding");
        finding
    }

    fn context<'a>(&'a self, listing: &'a Listing, token_id: &str) -> BidMintContext<'a> {
        BidMintContext {
            listing,
            issuer: &self.issuer,
            issuer_id: key(&self.issuer).id(),
            listing_signer: key(&self.operator).id(),
            agent_subject: key(&self.buyer).id(),
            side_keys: &self.side_keys,
            token_id: token_id.to_owned(),
            now: 120,
            grant_constraints: Vec::new(),
            dpop_required: None,
        }
    }
}

fn sealed_negative_result(issuer: &RoleSigner) -> Finding {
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
        evidence_cost: MonetaryAmount {
            units: 4_200,
            currency: "USD".to_string(),
        },
        runtime_assurance_tier: None,
        evidence_class: FindingEvidenceClass::Verified,
        replay_recipe_sha256: Some(hex64('c')),
        intent_commitment_receipt_id: None,
        bond_ref: "bond-req-listing-slashable-01".to_string(),
        status_feed_ref: "finding-status-feed-01".to_string(),
        license_ref: None,
        price_hint_ref: None,
        issuer: key(issuer).id(),
        issued_at: 100,
        expires_at: 5_000,
        signature: String::new(),
    };
    finding.finding_id = compute_finding_id(&finding).test_expect("finding id");
    sign_finding(finding, issuer).test_expect("producer signs finding")
}

/// Marketplace fixtures for the bid-path test, mirroring the construction
/// in `tests/bidding.rs` with finding-flavored values. The listed subject
/// is the seller's finding server under the existing `ToolServer` actor
/// kind, so no listing-schema change is involved.
fn finding_namespace(operator: &RoleSigner) -> GenericNamespaceOwnership {
    GenericNamespaceOwnership {
        namespace: "https://registry.seller.example".to_string(),
        owner_id: "seller-operator".to_string(),
        owner_name: Some("Seller Operator".to_string()),
        registry_url: "https://registry.seller.example".to_string(),
        signer: key(operator).id(),
        registered_at: 1,
        transferred_from_owner_id: None,
    }
}

fn signed_finding_listing(operator: &RoleSigner, finding: &Finding) -> SignedGenericListing {
    let body = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: FINDING_LISTING_ID.to_string(),
        namespace: "https://registry.seller.example".to_string(),
        published_at: 10,
        expires_at: Some(5_000),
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
            source_artifact_sha256: format!("sha-{FINDING_LISTING_ID}"),
        },
        boundary: GenericListingBoundary::default(),
    };
    SignedGenericListing::sign(body, operator).test_expect("sign finding listing")
}

fn finding_listing_entry(operator: &RoleSigner, finding: &Finding, price_units: u64) -> Listing {
    Listing {
        rank: 1,
        listing: signed_finding_listing(operator, finding),
        pricing: SignedListingPricingHint::sign(
            ListingPricingHint {
                schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
                listing_id: FINDING_LISTING_ID.to_string(),
                namespace: "https://registry.seller.example".to_string(),
                provider_operator_id: "seller-operator".to_string(),
                capability_scope: finding_scope(finding),
                price_per_call: MonetaryAmount {
                    units: price_units,
                    currency: "USD".to_string(),
                },
                sla: ListingSla {
                    max_latency_ms: 200,
                    availability_bps: 9_995,
                    throughput_rps: 100,
                },
                revocation_rate_bps: 5,
                recent_receipts_volume: 2_500,
                issued_at: 110,
                expires_at: 600,
            },
            operator,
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
            valid_until: 1_000,
            generated_at: 100,
        },
    }
}

fn finding_bid_request(finding: &Finding, max_price_units: u64) -> BidRequest {
    BidRequest {
        schema: BID_REQUEST_SCHEMA.to_string(),
        agent_id: "buyer-agent-7".to_string(),
        payout_destination: None,
        listing_id: FINDING_LISTING_ID.to_string(),
        max_price_per_call: MonetaryAmount {
            units: max_price_units,
            currency: "USD".to_string(),
        },
        window_seconds: 3_600,
        requested_scope: RequestedScope {
            server_id: FINDING_SERVER_ID.to_string(),
            tool_name: "read_finding".to_string(),
            max_invocations: Some(1),
            capability_scope_prefix: finding_scope(finding),
        },
        issued_at: 120,
    }
}

/// Buying a finding reuses the existing marketplace bid shape unchanged.
/// The listing id points at a finding listing instead of a tool listing;
/// the bid itself needs zero new fields.
#[test]
fn finding_purchase_reuses_marketplace_bid_shape() {
    let market = Market::new();
    let finding = market.finding();
    assert!(finding_bid_request(&finding, 900).validate().is_ok());
}

/// A finding listing clears the real `bid()` path with the colon-segment
/// scope convention, and the minted token is a generic one-shot priced
/// grant. The generic path mints exactly the provider-supplied constraints
/// it is handed and nothing more; the delivery commitment and the purchase
/// marker are authored by the finding purchase mint instead.
#[test]
fn finding_purchase_clears_the_real_bid_path() {
    let market = Market::new();
    let finding = market.finding();
    let listing = finding_listing_entry(&market.operator, &finding, 900);
    let request = SignedBidRequest::sign(finding_bid_request(&finding, 900), &market.buyer)
        .test_expect("sign finding bid");
    let expected_scope = finding_scope(&finding);
    assert_eq!(listing.pricing.body.capability_scope, expected_scope);
    assert_eq!(
        request.body.requested_scope.capability_scope_prefix,
        expected_scope
    );

    let ask = bid(&request, market.context(&listing, "finding-token-0001"))
        .test_expect("finding bid clears the marketplace path");
    let statement = ask
        .verify_as(&key(&market.issuer).id(), &market.side_keys)
        .test_expect("verify Capability ask");
    let offer = statement.body();
    assert_eq!(offer.schema, ASK_RESPONSE_SCHEMA);
    assert_eq!(offer.quoted_price.units, 900);
    let buyer = request
        .verify_as(&key(&market.buyer).id(), &market.side_keys)
        .test_expect("buyer signature");
    assert_eq!(offer.bid_digest, buyer.body_ref());
    let token = &offer.token_offer;
    assert_eq!(token.subject, *buyer.signer());
    assert_eq!(token.issuer, key(&market.issuer).id());
    assert_ne!(token.issuer, finding.issuer);
    assert_ne!(token.issuer, listing.listing.signer);
    assert!(token
        .verify_signature_at(&key(&market.issuer), 120)
        .test_expect("verify the token separately"));
    assert_eq!(token.scope.grants.len(), 1);
    let grant = token.scope.grants.first().test_expect("single grant");
    assert_eq!(grant.tool_name, "read_finding");
    assert_eq!(grant.max_invocations, Some(1));
    assert_eq!(
        grant.max_total_cost,
        Some(MonetaryAmount {
            units: 900,
            currency: "USD".to_string(),
        })
    );
    // Nothing the caller did not supply: an empty constraint list and a
    // bearer grant.
    assert!(grant.constraints.is_empty());
    assert_eq!(grant.dpop_required, None);
}

/// The buyer-local ceiling is deterministic, monotone in the supplied
/// re-derivation estimate, and capped by the supplied budget remainder. It
/// makes no claim about true value or authoritative funds.
#[test]
fn finding_bid_ceiling_at_ceiling_clears_and_above_ceiling_rejects_real_marketplace() {
    let mut basis = finding_bid_basis("4200");
    let ceiling = finding_bid_ceiling(&basis)
        .test_expect("compute buyer-local ceiling")
        .parse::<u64>()
        .test_expect("ceiling fits u64");
    // 4200 x 0.60 x 0.75 x 1.00 = 1890.
    assert_eq!(ceiling, 1_890);
    assert!(ceiling <= 4_200);

    let mut higher_quote = finding_bid_basis("8400");
    let higher_ceiling = finding_bid_ceiling(&higher_quote)
        .test_expect("compute higher buyer-local ceiling")
        .parse::<u64>()
        .test_expect("higher ceiling fits u64");
    assert!(higher_ceiling >= ceiling);

    let market = Market::new();
    let finding = market.finding();
    let affordable_listing = finding_listing_entry(&market.operator, &finding, ceiling);
    let affordable_request =
        SignedBidRequest::sign(finding_bid_request(&finding, ceiling), &market.buyer)
            .test_expect("sign affordable finding bid");
    let ask = bid(
        &affordable_request,
        market.context(&affordable_listing, "finding-token-at-ceiling"),
    )
    .test_expect("at-ceiling bid succeeds");
    assert_eq!(ask.body.quoted_price.units, ceiling);

    let overpriced_listing = finding_listing_entry(&market.operator, &finding, ceiling + 1);
    let overpriced_request =
        SignedBidRequest::sign(finding_bid_request(&finding, ceiling), &market.buyer)
            .test_expect("sign over-ceiling finding bid");
    assert!(matches!(
        bid(
            &overpriced_request,
            market.context(&overpriced_listing, "finding-token-over-ceiling")
        ),
        Err(BiddingError::BidCeilingTooLow)
    ));

    basis.policy.budget_remaining_units = "500".to_string();
    assert_eq!(
        finding_bid_ceiling(&basis).test_expect("compute budget-capped ceiling"),
        "500"
    );

    higher_quote.policy.would_have_run_bps = "0".to_string();
    assert_eq!(
        finding_bid_ceiling(&higher_quote).test_expect("compute zero-policy ceiling"),
        "0"
    );
}

#[test]
fn finding_producer_and_listing_operator_are_distinct_subject_pins() {
    let market = Market::new();
    let finding = market.finding();
    let operator = key(&market.operator).id();
    let producer = key(&market.producer).id();
    assert!(matches!(
        verify_finding(&finding, &operator, &market.keys),
        Err(chio_finding::FindingError::AuthorityMismatch("finding"))
    ));
    let listing = finding_listing_entry(&market.operator, &finding, 900);
    let request = SignedBidRequest::sign(finding_bid_request(&finding, 900), &market.buyer)
        .test_expect("buyer signs");
    let mut context = market.context(&listing, "finding-wrong-listing-pin");
    context.listing_signer = producer;
    assert_eq!(
        bid(&request, context).test_expect_err("incorrect listing authority"),
        BiddingError::AuthorityMismatch
    );
}

#[test]
fn finding_scope_is_bound_to_the_published_finding_id() {
    let market = Market::new();
    let finding = market.finding();
    let listing = finding_listing_entry(&market.operator, &finding, 900);
    let mut body = finding_bid_request(&finding, 900);
    body.requested_scope.capability_scope_prefix = format!("finding:{}-other", finding.finding_id);
    let request = SignedBidRequest::sign(body, &market.buyer).test_expect("different scope");
    assert_eq!(
        bid(&request, market.context(&listing, "finding-other-scope"))
            .test_expect_err("different finding scope"),
        BiddingError::ScopeOutsideListing
    );
}
