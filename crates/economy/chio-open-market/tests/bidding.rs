//! Integration coverage for the capability marketplace bid/ask protocol.

use chio_open_market::{
    bidding::{
        accept, bid, AcceptedBid, BidMintContext, BidRequest, BiddingError, RequestedScope,
        ReservationReceipt, SignedAcceptedBid, SignedAskResponse, SignedBidRequest,
        SignedReservationReceipt, VerifiedReservationReceipt, ACCEPTED_BID_SCHEMA,
        ASK_RESPONSE_SCHEMA, BID_REQUEST_SCHEMA, RESERVATION_RECEIPT_SCHEMA,
    },
    capability::scope::MonetaryAmount,
    crypto::{
        AuthorityRole, DisjointRoleKeys, KeyId, KeySet, Keypair, PublicKey, RoleSigner, Signer,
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

fn namespace(signer: &RoleSigner) -> GenericNamespaceOwnership {
    GenericNamespaceOwnership {
        namespace: "https://registry.chio.example".to_string(),
        owner_id: "operator-a".to_string(),
        owner_name: Some("Operator A".to_string()),
        registry_url: "https://registry.chio.example".to_string(),
        signer: id(signer),
        registered_at: 1,
        transferred_from_owner_id: None,
    }
}

fn signed_listing(
    signer: &RoleSigner,
    listing_id: &str,
    status: GenericListingStatus,
) -> SignedGenericListing {
    let body = GenericListingArtifact {
        schema: GENERIC_LISTING_ARTIFACT_SCHEMA.to_string(),
        listing_id: listing_id.to_string(),
        namespace: "https://registry.chio.example".to_string(),
        published_at: 10,
        expires_at: Some(5_000),
        status,
        namespace_ownership: namespace(signer),
        subject: GenericListingSubject {
            actor_kind: GenericListingActorKind::ToolServer,
            actor_id: "demo-server".to_string(),
            display_name: None,
            metadata_url: None,
            resolution_url: None,
            homepage_url: None,
        },
        compatibility: GenericListingCompatibilityReference {
            source_schema: "chio.certify.check.v1".to_string(),
            source_artifact_id: format!("artifact-{listing_id}"),
            source_artifact_sha256: format!("sha-{listing_id}"),
        },
        boundary: GenericListingBoundary::default(),
    };
    SignedGenericListing::sign(body, signer).test_expect("sign listing")
}

fn publisher() -> GenericRegistryPublisher {
    GenericRegistryPublisher {
        role: GenericRegistryPublisherRole::Origin,
        operator_id: "operator-a".to_string(),
        operator_name: Some("Operator A".to_string()),
        registry_url: "https://operator-a.chio.example".to_string(),
        upstream_registry_urls: Vec::new(),
    }
}

fn fresh() -> GenericListingReplicaFreshness {
    GenericListingReplicaFreshness {
        state: GenericListingFreshnessState::Fresh,
        age_secs: 20,
        max_age_secs: 300,
        valid_until: 1_000,
        generated_at: 100,
    }
}

fn pricing_hint(
    operator: &RoleSigner,
    listing_id: &str,
    units: u64,
    issued_at: u64,
    expires_at: u64,
) -> SignedListingPricingHint {
    pricing_hint_with_scope(
        operator,
        listing_id,
        units,
        issued_at,
        expires_at,
        "tools:search",
    )
}

fn pricing_hint_with_scope(
    operator: &RoleSigner,
    listing_id: &str,
    units: u64,
    issued_at: u64,
    expires_at: u64,
    capability_scope: &str,
) -> SignedListingPricingHint {
    SignedListingPricingHint::sign(
        ListingPricingHint {
            schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
            listing_id: listing_id.to_string(),
            namespace: "https://registry.chio.example".to_string(),
            provider_operator_id: "operator-a".to_string(),
            capability_scope: capability_scope.to_string(),
            price_per_call: MonetaryAmount {
                units,
                currency: "USD".to_string(),
            },
            sla: ListingSla {
                max_latency_ms: 200,
                availability_bps: 9_995,
                throughput_rps: 100,
            },
            revocation_rate_bps: 5,
            recent_receipts_volume: 2_500,
            issued_at,
            expires_at,
        },
        operator,
    )
    .test_expect("sign hint")
}

fn listing_entry(
    operator: &RoleSigner,
    status: GenericListingStatus,
    price_units: u64,
    pricing_expires_at: u64,
) -> Listing {
    Listing {
        rank: 1,
        listing: signed_listing(operator, "listing-1", status),
        pricing: pricing_hint(operator, "listing-1", price_units, 110, pricing_expires_at),
        publisher: publisher(),
        freshness: fresh(),
    }
}

fn bid_request(agent_id: &str, max_units: u64, window_seconds: u64, now: u64) -> BidRequest {
    BidRequest {
        schema: BID_REQUEST_SCHEMA.to_string(),
        agent_id: agent_id.to_string(),
        payout_destination: None,
        listing_id: "listing-1".to_string(),
        max_price_per_call: MonetaryAmount {
            units: max_units,
            currency: "USD".to_string(),
        },
        window_seconds,
        requested_scope: RequestedScope {
            server_id: "demo-server".to_string(),
            tool_name: "search".to_string(),
            max_invocations: Some(10),
            capability_scope_prefix: "tools:search".to_string(),
        },
        issued_at: now,
    }
}

fn reservation_receipt(ask: &SignedAskResponse) -> ReservationReceipt {
    ReservationReceipt {
        schema: RESERVATION_RECEIPT_SCHEMA.to_string(),
        receipt_id: "receipt-from-settlement".to_string(),
        agent_id: ask.body.agent_id.clone(),
        listing_id: ask.body.listing_id.clone(),
        // Opaque v1 field. This fixture conveys no verified ask identity.
        ask_digest: "a".repeat(64),
        reserved_amount: total_token_liability(ask),
    }
}

fn total_token_liability(ask: &SignedAskResponse) -> MonetaryAmount {
    let mut units = 0_u64;
    for grant in &ask.body.token_offer.scope.grants {
        let max_total_cost = grant
            .max_total_cost
            .as_ref()
            .test_expect("token grant has max total cost");
        assert_eq!(max_total_cost.currency, ask.body.quoted_price.currency);
        units = units
            .checked_add(max_total_cost.units)
            .test_expect("token liability does not overflow");
    }
    MonetaryAmount {
        units,
        currency: ask.body.quoted_price.currency.clone(),
    }
}

fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn key(signer: &RoleSigner) -> PublicKey {
    signer.public_key().test_expect("fixture public key")
}

fn id(signer: &RoleSigner) -> KeyId {
    key(signer).id()
}

struct Market {
    operator: RoleSigner,
    issuer: RoleSigner,
    buyer: RoleSigner,
    reservation_authority: RoleSigner,
    resolver: DisjointRoleKeys,
    side_keys: KeySet,
    listing: Listing,
}

impl Market {
    fn new() -> Self {
        let operator = signer(AuthorityRole::Subject);
        let buyer = signer(AuthorityRole::Subject);
        let issuer = signer(AuthorityRole::Capability);
        let reservation_authority = signer(AuthorityRole::FindingPool);
        let resolver = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, key(&operator)),
            (AuthorityRole::Subject, key(&buyer)),
            (AuthorityRole::Capability, key(&issuer)),
            (AuthorityRole::FindingPool, key(&reservation_authority)),
        ])
        .test_expect("independent enrollments");
        let side_keys = KeySet::from_untrusted_keys([key(&operator), key(&buyer), key(&issuer)])
            .test_expect("side keys");
        let listing = listing_entry(&operator, GenericListingStatus::Active, 100, 600);
        Self {
            operator,
            issuer,
            buyer,
            reservation_authority,
            resolver,
            side_keys,
            listing,
        }
    }

    fn submit(&self, body: BidRequest) -> Result<SignedAskResponse, BiddingError> {
        let request = SignedBidRequest::sign(body, &self.buyer).test_expect("buyer signs bid");
        let ask = bid(
            &request,
            BidMintContext {
                listing: &self.listing,
                issuer: &self.issuer,
                issuer_id: id(&self.issuer),
                listing_signer: id(&self.operator),
                agent_subject: id(&self.buyer),
                side_keys: &self.side_keys,
                token_id: "token-abc".to_owned(),
                now: 120,
                grant_constraints: Vec::new(),
                dpop_required: None,
            },
        )?;
        let buyer = request
            .verify(&self.resolver)
            .test_expect("verify buyer context");
        assert_eq!(ask.body.bid_digest, buyer.body_ref());
        Ok(ask)
    }

    fn ask(&self) -> SignedAskResponse {
        self.submit(bid_request("agent-alpha", 200, 600, 120))
            .test_expect("mint token")
    }

    fn reserve(
        &self,
        body: ReservationReceipt,
    ) -> Result<VerifiedReservationReceipt, BiddingError> {
        let signed = SignedReservationReceipt::sign(body, &self.reservation_authority)
            .test_expect("FindingPool signs reservation");
        VerifiedReservationReceipt::from_signed(
            &signed,
            &id(&self.reservation_authority),
            &self.resolver,
        )
    }

    fn acceptance_error(
        &self,
        ask: &SignedAskResponse,
        body: ReservationReceipt,
        now: u64,
    ) -> BiddingError {
        let reservation = self
            .reserve(body)
            .test_expect("verify authenticated reservation");
        accept(
            ask,
            &reservation,
            &self.buyer,
            now,
            &id(&self.issuer),
            &self.side_keys,
        )
        .test_expect_err("purchase cannot be authorized")
    }
}

#[test]
fn bid_happy_path_mints_token_and_accept_records_settlement() {
    let market = Market::new();
    let ask = market.ask();
    let statement = ask
        .clone()
        .verify_as(&id(&market.issuer), &market.side_keys)
        .test_expect("verify seller ask");
    let offer = statement.body();
    assert_eq!(offer.schema, ASK_RESPONSE_SCHEMA);
    assert_eq!(offer.quoted_price.units, 100);
    assert_eq!(offer.token_offer.subject, id(&market.buyer));
    assert_eq!(offer.token_offer.issuer, id(&market.issuer));
    assert!(offer
        .token_offer
        .verify_signature_at(&key(&market.issuer), 130)
        .test_expect("verify original token"));
    let reservation = market
        .reserve(reservation_receipt(&ask))
        .test_expect("verify reservation");
    assert_eq!(reservation.signer(), &id(&market.reservation_authority));
    assert_eq!(reservation.reserved_amount().units, 1_000);
    let result = accept(
        &ask,
        &reservation,
        &market.buyer,
        130,
        &id(&market.issuer),
        &market.side_keys,
    );
    assert_eq!(
        result.test_expect_err("v1 cannot establish settlement authority"),
        BiddingError::PurchaseEvidenceUnavailable
    );

    // Keep independent Subject signature coverage for the accepted-bid wire
    // record while the live settlement path awaits the S-3 evidence contract.
    let body = AcceptedBid {
        schema: ACCEPTED_BID_SCHEMA.to_owned(),
        listing_id: offer.listing_id.clone(),
        agent_id: offer.agent_id.clone(),
        bid_digest: offer.bid_digest,
        ask_digest: reservation.body().ask_digest.clone(),
        bid_receipt_id: reservation.receipt_id().to_owned(),
        quoted_price: offer.quoted_price.clone(),
        accepted_at: 130,
        token_id: offer.token_offer.id.clone(),
        token_subject: offer.token_offer.subject,
        token_expires_at: offer.token_offer.expires_at,
    };
    let accepted = SignedAcceptedBid::sign(body, &market.buyer).test_expect("isolated record");
    let verified = accepted
        .verify_as(&id(&market.buyer), &market.side_keys)
        .test_expect("verify acceptance record");
    assert_eq!(verified.body().schema, ACCEPTED_BID_SCHEMA);
    assert_eq!(verified.body().bid_receipt_id, "receipt-from-settlement");
    assert_eq!(verified.body().quoted_price.units, 100);
}

#[test]
fn accept_rejects_timestamp_before_ask_issuance() {
    let market = Market::new();
    let ask = market.ask();
    let error = market.acceptance_error(&ask, reservation_receipt(&ask), 119);
    assert_eq!(
        error,
        BiddingError::InvalidRequest("accepted_at must not precede ask issued_at".to_string())
    );
}

#[test]
fn accept_rejects_bogus_reservation_receipt() {
    let market = Market::new();
    let ask = market.ask();
    let mut receipt = reservation_receipt(&ask);
    receipt.ask_digest = "0".repeat(64);
    // Any syntactically valid digest fails to supply the missing trusted link.
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::PurchaseEvidenceUnavailable
    );
    let mut malformed = reservation_receipt(&ask);
    malformed.ask_digest = "bogus".to_owned();
    assert_eq!(
        market
            .reserve(malformed)
            .test_expect_err("malformed reference"),
        BiddingError::ReservationReceiptInvalid
    );
}

#[test]
fn reservation_receipt_verification_rejects_wrong_authority() {
    let market = Market::new();
    let other = signer(AuthorityRole::FindingPool);
    let resolver = DisjointRoleKeys::from_pins([
        (
            AuthorityRole::FindingPool,
            key(&market.reservation_authority),
        ),
        (AuthorityRole::FindingPool, key(&other)),
    ])
    .test_expect("two enrolled pool authorities");
    let signed = SignedReservationReceipt::sign(reservation_receipt(&market.ask()), &other)
        .test_expect("different reservation signer");
    signed
        .clone()
        .verify(&resolver)
        .test_expect("valid FindingPool signature");
    let error = VerifiedReservationReceipt::from_signed(
        &signed,
        &id(&market.reservation_authority),
        &resolver,
    )
    .test_expect_err("other pool cannot substitute for the selected authority");
    assert_eq!(error, BiddingError::ReservationReceiptInvalid);
}

#[test]
fn accept_rejects_underfunded_reservation_receipt() {
    let market = Market::new();
    let ask = market.ask();
    let mut receipt = reservation_receipt(&ask);
    receipt.reserved_amount.units -= 1;
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::ReservationReceiptInvalid
    );
}

#[test]
fn accept_rejects_single_call_reservation_for_multi_invocation_token() {
    let market = Market::new();
    let ask = market.ask();
    assert_eq!(
        total_token_liability(&ask).units,
        ask.body.quoted_price.units * 10
    );
    let mut receipt = reservation_receipt(&ask);
    receipt.reserved_amount = ask.body.quoted_price.clone();
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::ReservationReceiptInvalid
    );
}

#[test]
fn accept_rejects_reservation_identity_mismatch() {
    let market = Market::new();
    let ask = market.ask();
    let mut receipt = reservation_receipt(&ask);
    receipt.agent_id = "agent-other".to_string();
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::ReservationReceiptInvalid
    );
    let mut receipt = reservation_receipt(&ask);
    receipt.listing_id = "listing-other".to_string();
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::ReservationReceiptInvalid
    );
}

#[test]
fn accept_rejects_reservation_currency_mismatch() {
    let market = Market::new();
    let ask = market.ask();
    let mut receipt = reservation_receipt(&ask);
    receipt.reserved_amount.currency = "EUR".to_string();
    assert_eq!(
        market.acceptance_error(&ask, receipt, 130),
        BiddingError::ReservationReceiptInvalid
    );
}

#[test]
fn bid_fails_closed_on_stale_listing_freshness() {
    let mut market = Market::new();
    market.listing.freshness.state = GenericListingFreshnessState::Stale;
    let error = market
        .submit(bid_request("agent-alpha", 200, 300, 120))
        .test_expect_err("stale listing rejected");
    assert_eq!(error, BiddingError::ListingStale);
}

#[test]
fn bid_fails_closed_on_revoked_listing() {
    let mut market = Market::new();
    market.listing = listing_entry(&market.operator, GenericListingStatus::Revoked, 100, 600);
    let error = market
        .submit(bid_request("agent-alpha", 200, 300, 120))
        .test_expect_err("revoked listing rejected");
    assert_eq!(error, BiddingError::ListingNotActive);
}

#[test]
fn bid_refuses_mismatched_listing_id() {
    let market = Market::new();
    let mut request = bid_request("agent-alpha", 200, 300, 120);
    request.listing_id = "listing-999".to_string();
    assert_eq!(
        market.submit(request).test_expect_err("wrong listing"),
        BiddingError::ListingMismatch
    );
}

#[test]
fn bid_allows_deeper_scope_prefix_without_rewriting_tool_name() {
    let mut market = Market::new();
    market.listing.pricing = pricing_hint_with_scope(
        &market.operator,
        "listing-1",
        100,
        110,
        600,
        "tools:search:premium",
    );
    let mut request = bid_request("agent-alpha", 200, 600, 120);
    request.requested_scope.capability_scope_prefix = "tools:search:premium".to_owned();
    let ask = market
        .submit(request)
        .test_expect("deeper capability scope");
    assert_eq!(
        ask.body
            .token_offer
            .scope
            .grants
            .first()
            .test_expect("grant")
            .tool_name,
        "search"
    );
}

#[test]
fn bid_rejects_sibling_scope_prefixes() {
    let market = Market::new();
    let mut request = bid_request("agent-alpha", 200, 600, 120);
    request.requested_scope.capability_scope_prefix = "tools:searchable".to_string();
    let error = market
        .submit(request)
        .test_expect_err("sibling scope should be rejected");
    assert_eq!(error, BiddingError::ScopeOutsideListing);
}

#[test]
fn accept_refuses_empty_bid_receipt_id() {
    let market = Market::new();
    let mut receipt = reservation_receipt(&market.ask());
    receipt.receipt_id.clear();
    assert!(matches!(
        market.reserve(receipt),
        Err(BiddingError::InvalidRequest(_))
    ));
}

#[test]
fn accept_rejects_non_agent_acceptor_signature() {
    let market = Market::new();
    let ask = market.ask();
    let receipt = market
        .reserve(reservation_receipt(&ask))
        .test_expect("verify reservation");
    let wrong_buyer = accept(
        &ask,
        &receipt,
        &market.operator,
        130,
        &id(&market.issuer),
        &market.side_keys,
    );
    assert_eq!(
        wrong_buyer.test_expect_err("different Subject"),
        BiddingError::AuthorityMismatch
    );
    let wrong_role = accept(
        &ask,
        &receipt,
        &market.issuer,
        130,
        &id(&market.issuer),
        &market.side_keys,
    );
    assert_eq!(
        wrong_role.test_expect_err("seller cannot sign for buyer"),
        BiddingError::SigningRoleMismatch
    );
}

#[test]
fn bid_rejects_max_total_cost_overflow_instead_of_silently_saturating() {
    // Both integers must reach the multiplier through canonical JSON.
    // (2^32 + 2) * (2^32 - 1) exceeds u64::MAX.
    let price = u64::from(u32::MAX) + 3;
    let mut market = Market::new();
    market.listing = listing_entry(&market.operator, GenericListingStatus::Active, price, 600);
    let mut request = bid_request("agent-alpha", price, 300, 120);
    request.requested_scope.max_invocations = Some(u32::MAX);
    assert_eq!(
        market.submit(request).test_expect_err("overflow"),
        BiddingError::TotalCostOverflow
    );
}

#[test]
fn reservation_requires_current_finding_pool_enrollment_in_addition_to_the_pin() {
    let market = Market::new();
    let authority = key(&market.reservation_authority);
    let signed = SignedReservationReceipt::sign(
        reservation_receipt(&market.ask()),
        &market.reservation_authority,
    )
    .test_expect("original receipt");
    let pin = authority.id();
    VerifiedReservationReceipt::from_signed(&signed, &pin, &market.resolver)
        .test_expect("currently enrolled FindingPool");
    let subject_only = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, authority)])
        .test_expect("Subject-only enrollment");
    let removed = DisjointRoleKeys::from_pins([]).test_expect("empty enrollment");
    for resolver in [&subject_only, &removed] {
        let error = VerifiedReservationReceipt::from_signed(&signed, &pin, resolver)
            .test_expect_err("pin alone cannot retain enrollment");
        assert_eq!(error, BiddingError::UnresolvedSigner);
    }
}
