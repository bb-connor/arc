use super::*;
use crate::crypto::{
    sign_wrapped, verify_wrapped, DisjointRoleKeys, Keypair, PublicKey, SigningMessage,
    SigningOutcome,
};
use crate::listing::{
    GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
    GenericListingCompatibilityReference, GenericListingFreshnessState,
    GenericListingReplicaFreshness, GenericListingStatus, GenericListingSubject,
    GenericNamespaceOwnership, GenericRegistryPublisher, GenericRegistryPublisherRole,
    ListingPricingHint, ListingSla, SignedGenericListing, SignedListingPricingHint,
    GENERIC_LISTING_ARTIFACT_SCHEMA, LISTING_PRICING_HINT_SCHEMA,
};
use chio_core_types::Error;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use chio_test_support::prelude::*;

#[test]
fn invalid_request_helper_preserves_variant_message() {
    assert_eq!(
        invalid_request("agent_id must not be empty"),
        BiddingError::InvalidRequest("agent_id must not be empty".to_string())
    );
}

#[test]
fn bid_request_rejects_padded_required_fields() {
    let mut request = bid_request(" agent-alpha", 200, 300, 120);
    let error = request
        .validate()
        .test_expect_err("padded agent id rejected");
    assert!(matches!(error, BiddingError::InvalidRequest(message) if message.contains("agent_id")));

    request = bid_request("agent-alpha", 200, 300, 120);
    request.requested_scope.tool_name = "search ".to_string();
    let error = request
        .validate()
        .test_expect_err("padded tool name rejected");
    assert!(
        matches!(error, BiddingError::InvalidRequest(message) if message.contains("tool_name"))
    );
}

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

fn listing(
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

fn fresh_freshness() -> GenericListingReplicaFreshness {
    GenericListingReplicaFreshness {
        state: GenericListingFreshnessState::Fresh,
        age_secs: 20,
        max_age_secs: 300,
        valid_until: 1_000,
        generated_at: 100,
    }
}

fn pricing(
    signer: &RoleSigner,
    listing_id: &str,
    units: u64,
    issued_at: u64,
    expires_at: u64,
) -> SignedListingPricingHint {
    SignedListingPricingHint::sign(
        ListingPricingHint {
            schema: LISTING_PRICING_HINT_SCHEMA.to_string(),
            listing_id: listing_id.to_string(),
            namespace: "https://registry.chio.example".to_string(),
            provider_operator_id: "operator-a".to_string(),
            capability_scope: "tools:search".to_string(),
            price_per_call: MonetaryAmount {
                units,
                currency: "USD".to_string(),
            },
            sla: ListingSla {
                max_latency_ms: 250,
                availability_bps: 9_990,
                throughput_rps: 100,
            },
            revocation_rate_bps: 5,
            recent_receipts_volume: 1_000,
            issued_at,
            expires_at,
        },
        signer,
    )
    .test_expect("sign hint")
}

fn listing_entry(
    operator: &RoleSigner,
    status: GenericListingStatus,
    price_units: u64,
    pricing_issued_at: u64,
    pricing_expires_at: u64,
) -> Listing {
    Listing {
        rank: 1,
        listing: listing(operator, "listing-1", status),
        pricing: pricing(
            operator,
            "listing-1",
            price_units,
            pricing_issued_at,
            pricing_expires_at,
        ),
        publisher: publisher(),
        freshness: fresh_freshness(),
    }
}

fn bid_request(agent_id: &str, max_units: u64, window: u64, now: u64) -> BidRequest {
    BidRequest {
        schema: BID_REQUEST_SCHEMA.to_string(),
        agent_id: agent_id.to_string(),
        payout_destination: None,
        listing_id: "listing-1".to_string(),
        max_price_per_call: MonetaryAmount {
            units: max_units,
            currency: "USD".to_string(),
        },
        window_seconds: window,
        requested_scope: RequestedScope {
            server_id: "demo-server".to_string(),
            tool_name: "search".to_string(),
            max_invocations: Some(10),
            capability_scope_prefix: "tools:search".to_string(),
        },
        issued_at: now,
    }
}

fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn key(signer: &RoleSigner) -> PublicKey {
    signer.public_key().test_expect("test key")
}

fn id(signer: &RoleSigner) -> KeyId {
    key(signer).id()
}

struct Market {
    buyer: RoleSigner,
    operator: RoleSigner,
    issuer: RoleSigner,
    pool: RoleSigner,
    keys: KeySet,
    resolver: DisjointRoleKeys,
    listing: Listing,
    request: SignedBidRequest,
}

impl Market {
    fn new() -> Self {
        let buyer = signer(AuthorityRole::Subject);
        let operator = signer(AuthorityRole::Subject);
        let issuer = signer(AuthorityRole::Capability);
        let pool = signer(AuthorityRole::FindingPool);
        let keys = KeySet::from_untrusted_keys([key(&buyer), key(&operator), key(&issuer)])
            .test_expect("side keys");
        let resolver = DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, key(&buyer)),
            (AuthorityRole::Subject, key(&operator)),
            (AuthorityRole::Capability, key(&issuer)),
            (AuthorityRole::FindingPool, key(&pool)),
        ])
        .test_expect("distinct authority pins");
        let listing = listing_entry(&operator, GenericListingStatus::Active, 100, 110, 600);
        let request = SignedBidRequest::sign(bid_request("agent-alpha", 200, 300, 120), &buyer)
            .test_expect("sign bid");
        Self {
            buyer,
            operator,
            issuer,
            pool,
            keys,
            resolver,
            listing,
            request,
        }
    }

    fn context(&self) -> BidMintContext<'_> {
        BidMintContext {
            listing: &self.listing,
            issuer: &self.issuer,
            issuer_id: id(&self.issuer),
            listing_signer: id(&self.operator),
            agent_subject: id(&self.buyer),
            side_keys: &self.keys,
            token_id: "token-1".to_owned(),
            now: 120,
            grant_constraints: Vec::new(),
            dpop_required: None,
        }
    }

    fn ask(&self) -> SignedAskResponse {
        bid(&self.request, self.context()).test_expect("mint ask")
    }

    fn reservation(&self) -> SignedReservationReceipt {
        SignedReservationReceipt::sign(
            ReservationReceipt {
                schema: RESERVATION_RECEIPT_SCHEMA.to_owned(),
                receipt_id: "receipt-42".to_owned(),
                agent_id: self.request.body.agent_id.clone(),
                listing_id: self.request.body.listing_id.clone(),
                // Opaque v1 data only. There is no approved ask identity.
                ask_digest: "a".repeat(64),
                reserved_amount: MonetaryAmount {
                    units: 1_000,
                    currency: "USD".to_owned(),
                },
            },
            &self.pool,
        )
        .test_expect("sign reservation")
    }

    fn verified_reservation(&self) -> VerifiedReservationReceipt {
        VerifiedReservationReceipt::from_signed(
            &self.reservation(),
            &id(&self.pool),
            &self.resolver,
        )
        .test_expect("verify pinned reservation")
    }

    fn accept_error(&self, ask: &SignedAskResponse, now: u64) -> BiddingError {
        accept(
            ask,
            &self.verified_reservation(),
            &self.buyer,
            now,
            &id(&self.issuer),
            &self.keys,
        )
        .test_expect_err("no authority to sign an acceptance")
    }
}

#[test]
fn bid_happy_path_mints_scoped_capability_token() {
    let market = Market::new();
    let ask = market.ask();
    assert_eq!(ask.body.listing_id, "listing-1");
    assert_eq!(ask.body.agent_id, "agent-alpha");
    assert_eq!(ask.body.quoted_price.units, 100);
    assert_eq!(
        ask.body.bid_digest,
        market.request.body_ref().test_expect("bid reference")
    );
    assert_eq!(ask.signer, id(&market.issuer));
    assert_ne!(ask.signer, market.listing.listing.signer);
    let token = &ask.body.token_offer;
    assert_eq!(token.id, "token-1");
    assert_eq!(token.issuer, id(&market.issuer));
    assert_eq!(token.subject, id(&market.buyer));
    assert_eq!(token.scope.grants.len(), 1);
    let grant = token.scope.grants.first().test_expect("single grant");
    assert_eq!(grant.server_id, "demo-server");
    assert_eq!(
        grant
            .max_cost_per_invocation
            .as_ref()
            .test_expect("max cost")
            .units,
        100
    );
    assert_eq!(
        grant.max_total_cost.as_ref().test_expect("max total").units,
        1_000
    );
    assert!(token
        .verify_signature_at(&key(&market.issuer), 120)
        .test_expect("verify token"));
    ask.verify_as(&id(&market.issuer), &market.keys)
        .test_expect("verify ask");
}

#[test]
fn bid_refuses_a_future_request_before_capability_signing() {
    let market = Market::new();
    let signed_bid = |issued_at| {
        let mut body = market.request.body.clone();
        body.issued_at = issued_at;
        SignedBidRequest::sign(body, &market.buyer).test_expect("sign dated bid")
    };
    for issued_at in [119, 120] {
        let request = signed_bid(issued_at);
        let ask = bid(&request, market.context()).test_expect("bid has taken effect");
        assert_eq!(
            ask.body.bid_digest,
            request.body_ref().test_expect("bid reference")
        );
        assert_eq!(ask.body.issued_at, 120);
        assert_eq!(ask.body.expires_at, 420);
        assert_eq!(ask.body.token_offer.issued_at, ask.body.issued_at);
        assert_eq!(ask.body.token_offer.expires_at, ask.body.expires_at);
    }

    let counter = Arc::new(CountSigningCalls {
        public_key: key(&market.issuer),
        calls: AtomicUsize::new(0),
    });
    let issuer = RoleSigner::new(AuthorityRole::Capability, counter.clone());
    let mut context = market.context();
    context.issuer = &issuer;
    let future = signed_bid(121);
    assert_eq!(
        bid(&future, context).test_expect_err("future bid"),
        BiddingError::WindowOutOfBounds
    );
    assert_eq!(counter.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn bid_reference_binds_the_buyer_and_survives_resigning() {
    let market = Market::new();
    let reference = market.ask().body.bid_digest;
    let repeated = SignedBidRequest::sign(market.request.body.clone(), &market.buyer)
        .test_expect("buyer re-signs bid");
    let repeated_ask = bid(&repeated, market.context()).test_expect("mint repeated ask");
    assert_eq!(reference, repeated_ask.body.bid_digest);
    let other = SignedBidRequest::sign(market.request.body.clone(), &market.operator)
        .test_expect("another Subject signs");
    let mut context = market.context();
    context.agent_subject = id(&market.operator);
    assert_ne!(
        reference,
        bid(&other, context)
            .test_expect("independent buyer")
            .body
            .bid_digest
    );
}

#[test]
fn bid_rejects_unbound_token_issuer() {
    let market = Market::new();
    let other = signer(AuthorityRole::Capability);
    let mut context = market.context();
    context.issuer = &other;
    assert_eq!(
        bid(&market.request, context).test_expect_err("unexpected issuer"),
        BiddingError::AuthorityMismatch
    );
}

#[test]
fn bid_rejects_a_valid_bid_signed_by_another_key() {
    let market = Market::new();
    let other = SignedBidRequest::sign(market.request.body.clone(), &market.operator)
        .test_expect("different Subject");
    other
        .clone()
        .verify_as(&id(&market.operator), &market.keys)
        .test_expect("other signature valid");
    assert_eq!(
        bid(&other, market.context()).test_expect_err("wrong buyer"),
        BiddingError::BidSignerNotAgentSubject
    );
}

#[test]
fn bid_rejects_scope_widening_outside_listing_server() {
    let market = Market::new();
    let mut body = market.request.body.clone();
    body.requested_scope.server_id = "other-server".to_owned();
    let request = SignedBidRequest::sign(body, &market.buyer).test_expect("sign widened request");
    assert_eq!(
        bid(&request, market.context()).test_expect_err("wrong server"),
        BiddingError::ScopeOutsideListing
    );
}

#[test]
fn bid_fails_closed_on_revoked_listing() {
    let mut market = Market::new();
    market.listing.listing = listing(&market.operator, "listing-1", GenericListingStatus::Revoked);
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("revoked"),
        BiddingError::ListingNotActive
    );
}

#[test]
fn bid_fails_closed_on_stale_pricing_hint() {
    let mut market = Market::new();
    market.listing.pricing = pricing(&market.operator, "listing-1", 100, 110, 120);
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("expired"),
        BiddingError::PricingExpired
    );
}

#[test]
fn bid_fails_closed_on_tampered_listing_signature() {
    let mut market = Market::new();
    market.listing.listing.body.subject.actor_id = "forged-server".to_owned();
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("forged"),
        BiddingError::ListingSignatureInvalid
    );
}

#[test]
fn bid_fails_closed_when_max_price_below_advertised() {
    let market = Market::new();
    let request = SignedBidRequest::sign(bid_request("agent-alpha", 50, 300, 120), &market.buyer)
        .test_expect("buyer signs lower bid");
    assert_eq!(
        bid(&request, market.context()).test_expect_err("underbid"),
        BiddingError::BidCeilingTooLow
    );
}

#[test]
fn bid_rejects_tampered_bid_signature() {
    let mut market = Market::new();
    market.request.body.window_seconds = 999;
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("changed window"),
        BiddingError::BidSignatureInvalid
    );
}

#[test]
fn bid_rejects_an_unpinned_listing_and_a_swapped_pricing_key() {
    let mut market = Market::new();
    market.listing.pricing = pricing(&market.buyer, "listing-1", 100, 110, 600);
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("swapped hint"),
        BiddingError::AuthorityMismatch
    );
    market.listing.listing = listing(&market.buyer, "listing-1", GenericListingStatus::Active);
    assert_eq!(
        bid(&market.request, market.context()).test_expect_err("swapped listing and hint"),
        BiddingError::AuthorityMismatch
    );
}

#[test]
fn bid_missing_side_key_refuses_before_issue() {
    let market = Market::new();
    let empty = KeySet::default();
    let buyer_only = KeySet::from_untrusted_keys([key(&market.buyer)]).test_expect("buyer");
    for keys in [&empty, &buyer_only] {
        let mut context = market.context();
        context.side_keys = keys;
        assert_eq!(
            bid(&market.request, context).test_expect_err("missing pin"),
            BiddingError::UnresolvedSigner
        );
    }
}

#[test]
fn seller_binding_requires_the_authorized_subject_and_a_distinct_enrolled_issuer() {
    let market = Market::new();
    let seller = id(&market.operator);
    let binding = SellerCapabilityBinding {
        seller,
        issuer: id(&market.issuer),
    };
    binding
        .verify(&seller, &market.resolver)
        .test_expect("authorized seller");
    assert_eq!(
        binding.verify(&id(&market.buyer), &market.resolver),
        Err(BiddingError::AuthorityMismatch)
    );
    let reused = SellerCapabilityBinding {
        issuer: seller,
        ..binding
    };
    assert_eq!(
        reused.verify(&seller, &market.resolver),
        Err(BiddingError::AuthorityMismatch)
    );
    let wrong_role = SellerCapabilityBinding {
        issuer: id(&market.pool),
        ..binding
    };
    assert_eq!(
        wrong_role.verify(&seller, &market.resolver),
        Err(BiddingError::UnresolvedSigner)
    );
}

// A wire fixture for the live accepted-bid schema. It makes no claim
// that this opaque v1 ask digest or an isolated signature authorizes sale.
fn acceptance_fixture(
    ask: &SignedAskResponse,
    reservation: &VerifiedReservationReceipt,
) -> AcceptedBid {
    AcceptedBid {
        schema: ACCEPTED_BID_SCHEMA.to_owned(),
        listing_id: ask.body.listing_id.clone(),
        agent_id: ask.body.agent_id.clone(),
        bid_digest: ask.body.bid_digest,
        ask_digest: reservation.body().ask_digest.clone(),
        bid_receipt_id: reservation.receipt_id().to_owned(),
        quoted_price: ask.body.quoted_price.clone(),
        accepted_at: 130,
        token_id: ask.body.token_offer.id.clone(),
        token_subject: ask.body.token_offer.subject,
        token_expires_at: ask.body.token_offer.expires_at,
    }
}

#[test]
fn accept_records_receipt_and_verifies_ask_signature() {
    let market = Market::new();
    let ask = market.ask();
    let receipt = market.verified_reservation();
    assert_eq!(
        market.accept_error(&ask, 130),
        BiddingError::PurchaseEvidenceUnavailable
    );

    let accepted = SignedAcceptedBid::sign(acceptance_fixture(&ask, &receipt), &market.buyer)
        .test_expect("sign isolated acceptance statement");
    let encoded = serde_json::to_string(&accepted).test_expect("wire");
    assert!(!encoded.contains("pk1."));
    let decoded: SignedAcceptedBid = serde_json::from_str(&encoded).test_expect("decode");
    let verified = decoded
        .verify_as(&id(&market.buyer), &market.keys)
        .test_expect("buyer signature");
    assert_eq!(verified.body().listing_id, "listing-1");
    assert_eq!(verified.body().bid_receipt_id, "receipt-42");
    assert_eq!(verified.body().agent_id, "agent-alpha");
    assert_eq!(verified.body().token_id, "token-1");
    assert_eq!(verified.body().token_subject, id(&market.buyer));
    assert_eq!(verified.body().bid_digest, ask.body.bid_digest);
    assert_eq!(verified.body().ask_digest, receipt.body().ask_digest);
}

struct CountSigningCalls {
    public_key: PublicKey,
    calls: AtomicUsize,
}

impl Signer for CountSigningCalls {
    fn public_key(&self) -> chio_core_types::Result<PublicKey> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, _message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Err(Error::SigningFailed(
            "unexpected acceptance signing call".to_owned(),
        ))
    }
}

#[test]
fn pinned_reservation_alone_never_reaches_buyer_signing() {
    let market = Market::new();
    let counter = Arc::new(CountSigningCalls {
        public_key: key(&market.buyer),
        calls: AtomicUsize::new(0),
    });
    let buyer = RoleSigner::new(AuthorityRole::Subject, counter.clone());
    let result = accept(
        &market.ask(),
        &market.verified_reservation(),
        &buyer,
        130,
        &id(&market.issuer),
        &market.keys,
    );
    assert_eq!(
        result.test_expect_err("incomplete purchase evidence"),
        BiddingError::PurchaseEvidenceUnavailable
    );
    assert_eq!(counter.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn accept_rejects_tampered_ask_signature() {
    let market = Market::new();
    let mut ask = market.ask();
    ask.body.agent_id = "agent-evil".to_owned();
    assert_eq!(
        market.accept_error(&ask, 130),
        BiddingError::AskSignatureInvalid
    );
}

#[test]
fn accept_rejects_tampered_token_offer_signature() {
    let market = Market::new();
    let mut ask = market.ask();
    ask.body.token_offer.expires_at = ask.body.expires_at + 1;
    let signed = SignedAskResponse::sign(ask.body, &market.issuer).test_expect("re-sign outer ask");
    assert_eq!(
        market.accept_error(&signed, 130),
        BiddingError::TokenSignatureInvalid
    );
}

#[test]
fn accept_rejects_expired_ask() {
    let market = Market::new();
    let ask = market.ask();
    assert_eq!(
        market.accept_error(&ask, ask.body.expires_at),
        BiddingError::PricingExpired
    );
}

#[test]
fn accept_requires_the_pinned_issuer_on_both_original_signatures() {
    let market = Market::new();
    let other = signer(AuthorityRole::Capability);
    let mut ask = market.ask();
    let signed = SignedAskResponse::sign(ask.body.clone(), &other).test_expect("other Capability");
    assert_eq!(
        market.accept_error(&signed, 130),
        BiddingError::AuthorityMismatch
    );

    let mut token_body = ask.body.token_offer.body();
    token_body.issuer = id(&other);
    ask.body.token_offer = CapabilityToken::sign(token_body, &other).test_expect("other token");
    let signed =
        SignedAskResponse::sign(ask.body, &market.issuer).test_expect("authorized outer ask");
    assert_eq!(
        market.accept_error(&signed, 130),
        BiddingError::AuthorityMismatch
    );
}

#[test]
fn reservation_requires_a_pinned_finding_pool_and_an_intact_statement() {
    let market = Market::new();
    let mut signed = market.reservation();
    let expected = id(&market.pool);
    let wrong = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, key(&market.pool))])
        .test_expect("wrong enrollment");
    assert_eq!(
        VerifiedReservationReceipt::from_signed(&signed, &expected, &wrong),
        Err(BiddingError::UnresolvedSigner)
    );
    assert_eq!(
        VerifiedReservationReceipt::from_signed(&signed, &id(&market.buyer), &market.resolver),
        Err(BiddingError::ReservationReceiptInvalid)
    );
    signed.body.reserved_amount.units += 1;
    assert_eq!(
        VerifiedReservationReceipt::from_signed(&signed, &expected, &market.resolver),
        Err(BiddingError::ReservationReceiptInvalid)
    );
}

#[test]
fn accept_rejects_an_independently_signed_underfunded_reservation() {
    let market = Market::new();
    let ask = market.ask();
    let mut body = market.reservation().body;
    body.reserved_amount.units -= 1;
    let signed = SignedReservationReceipt::sign(body, &market.pool).test_expect("smaller amount");
    let receipt =
        VerifiedReservationReceipt::from_signed(&signed, &id(&market.pool), &market.resolver)
            .test_expect("valid receipt signature");
    let result = accept(
        &ask,
        &receipt,
        &market.buyer,
        130,
        &id(&market.issuer),
        &market.keys,
    );
    assert_eq!(
        result.test_expect_err("underfunded"),
        BiddingError::ReservationReceiptInvalid
    );
}

fn assert_wrong_role<T>(result: chio_core_types::Result<T>, expected: AuthorityRole) {
    assert!(matches!(result, Err(Error::RoleRefusedSchema { role }) if role == expected));
}

#[test]
fn venue_purchase_key_is_refused_for_capability() {
    let market = Market::new();
    let ask = market.ask();
    let mut token = ask.body.token_offer.body();
    token.issuer = id(&market.pool);
    assert_wrong_role(
        CapabilityToken::sign(token, &market.pool),
        AuthorityRole::FindingPool,
    );
    assert_wrong_role(
        SignedAskResponse::sign(ask.body, &market.pool),
        AuthorityRole::FindingPool,
    );
}

#[test]
fn bid_request_signed_under_capability_is_refused() {
    let market = Market::new();
    assert_wrong_role(
        SignedBidRequest::sign(market.request.body, &market.issuer),
        AuthorityRole::Capability,
    );
}

#[test]
fn ask_response_signed_under_subject_is_refused() {
    let market = Market::new();
    assert_wrong_role(
        SignedAskResponse::sign(market.ask().body, &market.buyer),
        AuthorityRole::Subject,
    );
}

#[test]
fn accepted_bid_signed_under_capability_is_refused() {
    let market = Market::new();
    let body = acceptance_fixture(&market.ask(), &market.verified_reservation());
    assert_wrong_role(
        SignedAcceptedBid::sign(body, &market.issuer),
        AuthorityRole::Capability,
    );
}

#[test]
fn reservation_receipt_signed_under_capability_is_refused() {
    let market = Market::new();
    assert_wrong_role(
        SignedReservationReceipt::sign(market.reservation().body, &market.issuer),
        AuthorityRole::Capability,
    );
}

#[test]
fn listing_pricing_hint_signed_under_capability_is_refused() {
    let market = Market::new();
    assert_wrong_role(
        SignedListingPricingHint::sign(market.listing.pricing.body, &market.issuer),
        AuthorityRole::Capability,
    );
}

#[test]
fn operator_purchase_job_signed_under_finding_pool_is_refused() {
    const SCHEMA: &str = "chio.finding.operator-purchase-job.v1";
    let market = Market::new();
    let ask = market.ask();
    let (outcome, _) = sign_wrapped(&market.buyer, SCHEMA, &ask.body)
        .test_expect("buyer Subject signs an operator purchase job");
    verify_wrapped(&key(&market.buyer), SCHEMA, &ask.body, &outcome.signature)
        .test_expect("verify job with pinned buyer");
    assert_wrong_role(
        sign_wrapped(&market.pool, SCHEMA, &ask.body),
        AuthorityRole::FindingPool,
    );
}

#[test]
fn finding_binding_accepts_the_issuer_or_authorized_delegate_only() {
    let market = Market::new();
    let origin = id(&market.buyer);
    let delegate = id(&market.operator);
    for seller in [origin, delegate] {
        SellerCapabilityBinding {
            seller,
            issuer: id(&market.issuer),
        }
        .verify_for_finding(&origin, &delegate, &market.resolver)
        .test_expect("policy explicitly names an authorized Subject");
    }
    let unrelated = signer(AuthorityRole::Subject);
    let resolver = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, key(&unrelated)),
        (AuthorityRole::Capability, key(&market.issuer)),
    ])
    .test_expect("enrolled, unrelated Subject");
    let policy = SellerCapabilityBinding {
        seller: id(&unrelated),
        issuer: id(&market.issuer),
    };
    assert_eq!(
        policy.verify_for_finding(&origin, &delegate, &resolver),
        Err(BiddingError::AuthorityMismatch)
    );
}

#[test]
fn bid_rejects_cached_freshness_after_the_validity_window() {
    let market = Market::new();
    let mut context = market.context();
    context.now = 401;
    assert!(market.listing.pricing.body.is_live_at(context.now));
    assert_eq!(
        bid(&market.request, context).test_expect_err("stale snapshot"),
        BiddingError::ListingStale
    );
}

#[test]
fn bid_refuses_a_seller_key_change_between_token_and_ask() {
    struct Rotating {
        original: Keypair,
        replacement: Keypair,
        signed: AtomicUsize,
    }

    impl Signer for Rotating {
        fn public_key(&self) -> chio_core_types::Result<PublicKey> {
            if self.signed.load(Ordering::Relaxed) < 2 {
                Ok(self.original.public_key())
            } else {
                Ok(self.replacement.public_key())
            }
        }

        fn sign(&self, message: SigningMessage<'_>) -> chio_core_types::Result<SigningOutcome> {
            let selected = if self.signed.fetch_add(1, Ordering::Relaxed) == 0 {
                &self.original
            } else {
                &self.replacement
            };
            Signer::sign(selected, message)
        }
    }

    let market = Market::new();
    let rotating = Arc::new(Rotating {
        original: Keypair::generate(),
        replacement: Keypair::generate(),
        signed: AtomicUsize::new(0),
    });
    let issuer = RoleSigner::new(AuthorityRole::Capability, rotating.clone());
    let mut context = market.context();
    context.issuer = &issuer;
    context.issuer_id = id(&issuer);
    assert_eq!(
        bid(&market.request, context).test_expect_err("changed signer"),
        BiddingError::AuthorityMismatch
    );
    assert_eq!(rotating.signed.load(Ordering::Relaxed), 2);
}

#[test]
fn bidding_wire_refuses_embedded_identity_material() {
    let market = Market::new();
    let ask = market.ask();
    let mut value = serde_json::to_value(&market.request).test_expect("encode bid");
    value.as_object_mut().test_expect("bid").insert(
        "signerKey".to_owned(),
        serde_json::json!(key(&market.buyer)),
    );
    assert!(serde_json::from_value::<SignedBidRequest>(value).is_err());
    let mut body = serde_json::to_value(acceptance_fixture(&ask, &market.verified_reservation()))
        .test_expect("encode acceptance");
    body.as_object_mut().test_expect("accepted").insert(
        "tokenSubject".to_owned(),
        serde_json::json!(key(&market.buyer)),
    );
    assert!(serde_json::from_value::<AcceptedBid>(body).is_err());
}
