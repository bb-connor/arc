//! Independent deployment pins for signed purchase and recovery controls.

use super::*;
use crate::bidding::{
    AcceptedBid, AskResponse, BidRequest, RequestedScope, ReservationReceipt, SignedAcceptedBid,
    SignedAskResponse, SignedBidRequest, SignedReservationReceipt, ACCEPTED_BID_SCHEMA,
    ASK_RESPONSE_SCHEMA, BID_REQUEST_SCHEMA, RESERVATION_RECEIPT_SCHEMA,
};
use crate::capability::{
    scope::{
        ChioScope, Constraint, FindingPurchaseMarkerV1, FindingSettlementSelector, MonetaryAmount,
        Operation, ToolGrant,
    },
    token::CapabilityTokenBody,
};
use crate::crypto::{DisjointRoleKeys, Keypair, RoleSigner, Signer};
use crate::listing::{
    GenericListingActorKind, GenericListingArtifact, GenericListingBoundary,
    GenericListingCompatibilityReference, GenericListingStatus, GenericListingSubject,
    GenericNamespaceOwnership, ListingPricingHint, ListingSla, SignedGenericListing,
    SignedListingPricingHint, GENERIC_LISTING_ARTIFACT_SCHEMA, LISTING_PRICING_HINT_SCHEMA,
};
use chio_finding::{FindingPurchaseContext, PURCHASE_CONTEXT_SCHEMA};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub(super) const LISTING: &str = "listing-1";
pub(super) const SERVER: &str = "finding-server";
pub(super) const TOOL: &str = "read_finding";
const OPERATOR: &str = "publisher";
const REGISTRY: &str = "https://registry.example";

pub(super) fn wire(value: &impl serde::Serialize) -> TestResult<String> {
    Ok(String::from_utf8(crate::canonical_json_bytes(value)?)?)
}

pub(crate) fn signer(role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::generate()))
}

fn policy(label: &str, key: KeyId) -> FindingAuthorityKeyPolicy {
    FindingAuthorityKeyPolicy {
        authority_id: label.into(),
        key,
        key_epoch: 1,
        valid_from: 1,
        valid_until: 300,
        rotation_policy_ref: format!("rotation/{label}"),
        revocation_status_ref: format!("status/{label}"),
    }
}

pub(crate) struct Fixture {
    pub(crate) authorities: PurchaseVerificationAuthorities,
    pub(crate) token_body: CapabilityTokenBody,
    pub(crate) issuer: RoleSigner,
    pub(super) buyer: RoleSigner,
    pub(super) publisher: RoleSigner,
    pub(super) pool: RoleSigner,
    pub(super) other_issuer: RoleSigner,
    pub(super) other_pool: RoleSigner,
    pub(super) listing: SignedGenericListing,
    pub(super) pricing: SignedListingPricingHint,
    pub(super) bid: SignedBidRequest,
    pub(crate) ask: SignedAskResponse,
    pub(super) accepted: SignedAcceptedBid,
    pub(super) reservation: SignedReservationReceipt,
    finding_id: String,
    digest: String,
}

impl Fixture {
    pub(crate) fn new() -> TestResult<Self> {
        let issuer = signer(AuthorityRole::Capability);
        let buyer = signer(AuthorityRole::Subject);
        let publisher = signer(AuthorityRole::Subject);
        let pool = signer(AuthorityRole::FindingPool);
        let other_pool = signer(AuthorityRole::FindingPool);
        let other_issuer = signer(AuthorityRole::Capability);
        let seller = signer(AuthorityRole::Subject);
        let record = signer(AuthorityRole::Subject);
        let venue = signer(AuthorityRole::Subject);
        let governance = signer(AuthorityRole::Subject);
        let collateral = signer(AuthorityRole::Subject);
        let pins = [
            &issuer,
            &buyer,
            &publisher,
            &pool,
            &other_issuer,
            &other_pool,
            &seller,
            &record,
            &venue,
            &governance,
            &collateral,
        ]
        .into_iter()
        .map(|key| Ok((key.role(), key.public_key()?)))
        .collect::<chio_core_types::Result<Vec<_>>>()?;
        let authorities = PurchaseVerificationAuthorities {
            keys: Arc::new(DisjointRoleKeys::from_pins(pins)?),
            finding_issuer: seller.public_key()?.id(),
            venue_authority: venue.public_key()?.id(),
            venue_id: "venue".into(),
            listing_signer: publisher.public_key()?.id(),
            governance_authority: governance.public_key()?.id(),
            collateral_authority: collateral.public_key()?.id(),
            seller_capability: SellerCapabilityBinding {
                seller: seller.public_key()?.id(),
                issuer: issuer.public_key()?.id(),
            },
            reservation_authority: policy("reservation", pool.public_key()?.id()),
            purchase_authority: policy("purchase", record.public_key()?.id()),
        };
        let finding_id = "b".repeat(64);
        let digest = "c".repeat(64);
        let listing = listing(&publisher)?;
        let price = MonetaryAmount {
            units: 50,
            currency: "USD".into(),
        };
        let scope = format!("finding:{finding_id}");
        let pricing = SignedListingPricingHint::sign(
            ListingPricingHint {
                schema: LISTING_PRICING_HINT_SCHEMA.into(),
                listing_id: LISTING.into(),
                namespace: REGISTRY.into(),
                provider_operator_id: OPERATOR.into(),
                capability_scope: scope.clone(),
                price_per_call: price.clone(),
                sla: ListingSla {
                    max_latency_ms: 250,
                    availability_bps: 9_990,
                    throughput_rps: 50,
                },
                revocation_rate_bps: 25,
                recent_receipts_volume: 1_000,
                issued_at: 10,
                expires_at: 300,
            },
            &publisher,
        )?;
        let bid = SignedBidRequest::sign(
            BidRequest {
                schema: BID_REQUEST_SCHEMA.into(),
                agent_id: "buyer".into(),
                payout_destination: None,
                listing_id: LISTING.into(),
                max_price_per_call: price.clone(),
                window_seconds: 100,
                requested_scope: RequestedScope {
                    server_id: SERVER.into(),
                    tool_name: TOOL.into(),
                    max_invocations: Some(1),
                    capability_scope_prefix: scope,
                },
                issued_at: 90,
            },
            &buyer,
        )?;
        let token_body = CapabilityTokenBody {
            id: "capability-original".into(),
            issuer: issuer.public_key()?.id(),
            subject: buyer.public_key()?.id(),
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: SERVER.into(),
                    tool_name: TOOL.into(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![
                        Constraint::OutputDigestSha256(digest.clone()),
                        Constraint::RequireFindingPurchase(Box::new(FindingPurchaseMarkerV1 {
                            finding_id: finding_id.clone(),
                            listing_id: LISTING.into(),
                            settlement: FindingSettlementSelector::LocalReversibleHold,
                        })),
                    ],
                    max_invocations: Some(1),
                    dpop_required: Some(true),
                    max_cost_per_invocation: Some(price.clone()),
                    max_total_cost: Some(price.clone()),
                }],
                resource_grants: vec![],
                prompt_grants: vec![],
            },
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let ask = SignedAskResponse::sign(
            AskResponse {
                schema: ASK_RESPONSE_SCHEMA.into(),
                listing_id: LISTING.into(),
                agent_id: "buyer".into(),
                bid_digest: bid.body_ref()?,
                quoted_price: price.clone(),
                token_offer: CapabilityToken::sign(token_body.clone(), &issuer)?,
                issued_at: 100,
                expires_at: 200,
            },
            &issuer,
        )?;
        // This deliberately opaque v1 string proves no link to the ask.
        let ask_digest = "e".repeat(64);
        let accepted = SignedAcceptedBid::sign(
            AcceptedBid {
                schema: ACCEPTED_BID_SCHEMA.into(),
                listing_id: LISTING.into(),
                agent_id: "buyer".into(),
                bid_digest: bid.body_ref()?,
                ask_digest: ask_digest.clone(),
                bid_receipt_id: "receipt".into(),
                quoted_price: price.clone(),
                accepted_at: 120,
                token_id: token_body.id.clone(),
                token_subject: token_body.subject,
                token_expires_at: token_body.expires_at,
            },
            &buyer,
        )?;
        let reservation = SignedReservationReceipt::sign(
            ReservationReceipt {
                schema: RESERVATION_RECEIPT_SCHEMA.into(),
                receipt_id: "receipt".into(),
                agent_id: "buyer".into(),
                listing_id: LISTING.into(),
                ask_digest,
                reserved_amount: price,
            },
            &pool,
        )?;
        Ok(Self {
            authorities,
            token_body,
            issuer,
            buyer,
            publisher,
            pool,
            other_pool,
            other_issuer,
            listing,
            pricing,
            bid,
            ask,
            accepted,
            reservation,
            finding_id,
            digest,
        })
    }

    // Tests exercise the signed goods and handshake stages directly, before
    // the final v1 refusal. No unsigned stub reaches a production verifier.
    pub(super) fn context(&self) -> TestResult<FindingPurchaseContext> {
        Ok(FindingPurchaseContext {
            schema: PURCHASE_CONTEXT_SCHEMA.into(),
            finding_json: String::new(),
            listing_envelope_json: wire(&self.listing)?,
            pricing_hint_envelope_json: wire(&self.pricing)?,
            venue_admission_envelope_json: String::new(),
            market_terms_envelope_json: String::new(),
            seller_authorization_envelope_json: String::new(),
            verifier_profile_envelope_json: String::new(),
            seller_backing_envelope_json: String::new(),
            verifier_report_envelope_json: String::new(),
            bid_request_envelope_json: wire(&self.bid)?,
            ask_response_envelope_json: wire(&self.ask)?,
            accepted_bid_envelope_json: wire(&self.accepted)?,
            reservation_receipt_envelope_json: wire(&self.reservation)?,
            reservation_store_key: "store".into(),
            token_offer_json: wire(&self.ask.body.token_offer)?,
        })
    }

    pub(super) fn check(
        &self,
        context: &FindingPurchaseContext,
        presented: &CapabilityToken,
    ) -> Result<(), PurchaseVerificationError> {
        let expected = admission::Goods {
            listing_ref: self
                .listing
                .body_ref()
                .map_err(|_| PurchaseVerificationError::Member("listing"))?,
            pricing_hint_ref: self
                .pricing
                .body_ref()
                .map_err(|_| PurchaseVerificationError::Member("pricing_hint"))?,
            finding_id: &self.finding_id,
            listing_id: LISTING,
            server_id: SERVER,
            publisher_operator_id: OPERATOR,
            capability_scope: &self.pricing.body.capability_scope,
        };
        let hint = admission::verify_goods(context, &expected, &self.authorities)?;
        let inputs = PurchaseVerificationInputs {
            marker_finding_id: &self.finding_id,
            marker_listing_id: LISTING,
            expected_output_digest: &self.digest,
            caller_subject: self.token_body.subject,
            context_b64: "",
            capability: presented,
            server_id: SERVER,
            tool_name: TOOL,
            arguments: &serde_json::json!({"finding_id": self.finding_id}),
        };
        handshake::verify_handshake(context, &inputs, &self.authorities, hint.body())
    }
}

fn listing(publisher: &RoleSigner) -> TestResult<SignedGenericListing> {
    Ok(SignedGenericListing::sign(
        GenericListingArtifact {
            schema: GENERIC_LISTING_ARTIFACT_SCHEMA.into(),
            listing_id: LISTING.into(),
            namespace: REGISTRY.into(),
            published_at: 10,
            expires_at: Some(300),
            status: GenericListingStatus::Active,
            namespace_ownership: GenericNamespaceOwnership {
                namespace: REGISTRY.into(),
                owner_id: OPERATOR.into(),
                owner_name: None,
                registry_url: REGISTRY.into(),
                signer: publisher.public_key()?.id(),
                registered_at: 1,
                transferred_from_owner_id: None,
            },
            subject: GenericListingSubject {
                actor_kind: GenericListingActorKind::ToolServer,
                actor_id: SERVER.into(),
                display_name: None,
                metadata_url: None,
                resolution_url: None,
                homepage_url: None,
            },
            compatibility: GenericListingCompatibilityReference {
                source_schema: "chio.certify.check.v1".into(),
                source_artifact_id: "artifact".into(),
                source_artifact_sha256: "a".repeat(64),
            },
            boundary: GenericListingBoundary::default(),
        },
        publisher,
    )?)
}
