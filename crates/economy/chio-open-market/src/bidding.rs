//! Capability marketplace bid/ask protocol.
//!
//! A [`BidRequest`] is an agent's signed offer to purchase a time-bounded
//! capability under a published listing. The provider authenticates the
//! [`Listing`] and pricing hint under the same pinned Subject key, mints
//! a scoped [`CapabilityToken`], and returns an [`AskResponse`] binding the
//! ask to a signed quote. [`accept`] verifies the submitted evidence and
//! refuses to sign until the protocol can bind the ask independently of
//! the token signature and supply the required purchase authorizations.
//!
//! Every step is fail-closed:
//!
//! - A listing that is revoked / retired / suspended / superseded refuses
//!   to mint.
//! - A listing whose pricing hint is stale (past `expires_at`) refuses to
//!   mint.
//! - A listing whose freshness window has elapsed refuses to mint.
//! - A bid below the provider's advertised price is rejected.

use serde::{Deserialize, Serialize};

use crate::authority::enrolled_key;
use crate::capability::{
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use crate::crypto::{AuthorityRole, KeyId, KeySet, RoleKeyResolver, RoleSigner, Signer};
use crate::listing::{normalize_namespace, GenericListingStatus, Listing};
use crate::receipt::lineage::{SignedBodyRef, SignedExportEnvelope};

/// Schema for bid requests that the marketplace signs canonically.
pub const BID_REQUEST_SCHEMA: &str = "chio.marketplace.bid-request.v1";

/// Schema for signed ask responses.
pub const ASK_RESPONSE_SCHEMA: &str = "chio.marketplace.ask-response.v1";

/// Schema for accepted bid records.
pub const ACCEPTED_BID_SCHEMA: &str = "chio.marketplace.accepted-bid.v1";

/// Schema for signed funds reservation receipts.
pub const RESERVATION_RECEIPT_SCHEMA: &str = "chio.marketplace.reservation-receipt.v1";

/// Outcome kinds returned when a bid cannot be honored.
#[derive(Debug, thiserror::Error, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind", content = "message")]
pub enum BiddingError {
    #[error("bid request invalid: {0}")]
    InvalidRequest(String),
    #[error("bid request signature is not verifiable")]
    BidSignatureInvalid,
    #[error("bid request is not signed by the agent subject the grant binds to")]
    BidSignerNotAgentSubject,
    #[error("listing signature is not verifiable")]
    ListingSignatureInvalid,
    #[error("listing pricing hint signature is not verifiable")]
    PricingSignatureInvalid,
    #[error("listing is not active in the marketplace")]
    ListingNotActive,
    #[error("listing is stale: freshness window has elapsed")]
    ListingStale,
    #[error("listing pricing hint has expired")]
    PricingExpired,
    #[error("bid listing id does not match resolved listing")]
    ListingMismatch,
    #[error("bid currency does not match the advertised pricing currency")]
    CurrencyMismatch,
    #[error("bid ceiling is below the quoted price")]
    BidCeilingTooLow,
    #[error("requested scope capability_scope prefix does not match listing")]
    ScopeOutsideListing,
    #[error("requested window is outside the allowed bounds")]
    WindowOutOfBounds,
    #[error("max_total_cost overflow: advertised price * max_invocations exceeds u64")]
    TotalCostOverflow,
    #[error("listing, pricing, or issuer authority is not bound to the provider")]
    AuthorityMismatch,
    #[error("the required signer is unavailable for its role")]
    UnresolvedSigner,
    #[error("the signing credential has the wrong role")]
    SigningRoleMismatch,
    #[error("ask response signature is not verifiable")]
    AskSignatureInvalid,
    #[error("the current purchase evidence cannot establish ask identity, status and consent")]
    PurchaseEvidenceUnavailable,
    #[error("capability token offer signature is not verifiable")]
    TokenSignatureInvalid,
    #[error("funds reservation receipt is invalid for the accepted bid")]
    ReservationReceiptInvalid,
}

fn verification_error(error: chio_core_types::Error, invalid: BiddingError) -> BiddingError {
    match error {
        chio_core_types::Error::UnresolvedSigner { .. } => BiddingError::UnresolvedSigner,
        chio_core_types::Error::SignerKeyMismatch => BiddingError::AuthorityMismatch,
        chio_core_types::Error::RoleRefusedSchema { .. } => BiddingError::SigningRoleMismatch,
        _ => invalid,
    }
}

fn invalid_request(message: impl Into<String>) -> BiddingError {
    BiddingError::InvalidRequest(message.into())
}

fn validate_required_field(value: &str, field: &str) -> Result<(), BiddingError> {
    if value.trim().is_empty() {
        Err(invalid_request(format!("{field} must not be empty")))
    } else if value.trim() != value {
        Err(invalid_request(format!(
            "{field} must not contain surrounding whitespace"
        )))
    } else {
        Ok(())
    }
}

/// A bid request issued by an agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BidRequest {
    pub schema: String,
    pub agent_id: String,
    /// Buyer-signed settlement address. Generic bids may omit it, while
    /// cognition-market purchase coordinators require a valid EVM address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payout_destination: Option<String>,
    pub listing_id: String,
    pub max_price_per_call: MonetaryAmount,
    pub window_seconds: u64,
    pub requested_scope: RequestedScope,
    pub issued_at: u64,
}

impl BidRequest {
    pub fn validate(&self) -> Result<(), BiddingError> {
        if self.schema != BID_REQUEST_SCHEMA {
            return Err(invalid_request(format!(
                "unsupported bid request schema: {}",
                self.schema
            )));
        }
        validate_required_field(&self.agent_id, "agent_id")?;
        if let Some(destination) = self.payout_destination.as_deref() {
            validate_required_field(destination, "payout_destination")?;
        }
        validate_required_field(&self.listing_id, "listing_id")?;
        if self.max_price_per_call.units == 0 {
            return Err(invalid_request(
                "max_price_per_call.units must be greater than zero",
            ));
        }
        validate_required_field(
            &self.max_price_per_call.currency,
            "max_price_per_call.currency",
        )?;
        if self.window_seconds == 0 {
            return Err(BiddingError::WindowOutOfBounds);
        }
        self.requested_scope.validate()?;
        Ok(())
    }
}

/// Requested scope narrowing for the minted capability token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedScope {
    pub server_id: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_invocations: Option<u32>,
    /// Capability scope prefix the listing must advertise.
    pub capability_scope_prefix: String,
}

impl RequestedScope {
    pub fn validate(&self) -> Result<(), BiddingError> {
        validate_required_field(&self.server_id, "requested_scope.server_id")?;
        validate_required_field(&self.tool_name, "requested_scope.tool_name")?;
        validate_required_field(
            &self.capability_scope_prefix,
            "requested_scope.capability_scope_prefix",
        )?;
        Ok(())
    }
}

pub type SignedBidRequest = SignedExportEnvelope<BidRequest>;

/// The provider's signed response quoting a price and minting a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AskResponse {
    pub schema: String,
    pub listing_id: String,
    pub agent_id: String,
    /// Verified buyer and originating [`BidRequest`] body, excluding signature bytes.
    pub bid_digest: SignedBodyRef,
    pub quoted_price: MonetaryAmount,
    /// Minted capability token bound to the agent subject with the
    /// provider's issuer key.
    pub token_offer: CapabilityToken,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub type SignedAskResponse = SignedExportEnvelope<AskResponse>;

/// Settlement acceptance record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptedBid {
    pub schema: String,
    pub listing_id: String,
    pub agent_id: String,
    pub bid_digest: SignedBodyRef,
    /// Retained v1 field. This cannot establish a signature-independent ask identity.
    pub ask_digest: String,
    /// The receipt identifier issued by the kernel when the agent's funds
    /// were reserved for this ask.
    pub bid_receipt_id: String,
    pub quoted_price: MonetaryAmount,
    pub accepted_at: u64,
    pub token_id: String,
    pub token_subject: KeyId,
    pub token_expires_at: u64,
}

pub type SignedAcceptedBid = SignedExportEnvelope<AcceptedBid>;

/// Signed funds reservation receipt material.
///
/// The open-market crate deliberately does not depend on a receipt store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReservationReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub agent_id: String,
    pub listing_id: String,
    pub ask_digest: String,
    pub reserved_amount: MonetaryAmount,
}

impl ReservationReceipt {
    fn validate(&self) -> Result<(), BiddingError> {
        if self.schema != RESERVATION_RECEIPT_SCHEMA {
            return Err(invalid_request(format!(
                "unsupported reservation receipt schema: {}",
                self.schema
            )));
        }
        validate_required_field(&self.receipt_id, "reservation.receipt_id")?;
        validate_required_field(&self.agent_id, "reservation.agent_id")?;
        validate_required_field(&self.listing_id, "reservation.listing_id")?;
        validate_required_field(
            &self.reserved_amount.currency,
            "reservation.reserved_amount.currency",
        )?;
        if self.reserved_amount.units == 0 {
            return Err(BiddingError::ReservationReceiptInvalid);
        }
        if !is_lowercase_sha256(&self.ask_digest) {
            return Err(BiddingError::ReservationReceiptInvalid);
        }
        Ok(())
    }
}

pub type SignedReservationReceipt = SignedExportEnvelope<ReservationReceipt>;

/// Authenticates the reservation statement under the separately pinned
/// FindingPool key. This witness alone establishes neither current status
/// nor the buyer's acceptance or the payer's debit authorization.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedReservationReceipt {
    signer: KeyId,
    body: ReservationReceipt,
}

impl VerifiedReservationReceipt {
    pub fn from_signed(
        receipt: &SignedReservationReceipt,
        expected_reservation_authority: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<Self, BiddingError> {
        if &receipt.signer != expected_reservation_authority {
            return Err(BiddingError::ReservationReceiptInvalid);
        }
        let verified = receipt
            .clone()
            .verify(keys)
            .map_err(|error| verification_error(error, BiddingError::ReservationReceiptInvalid))?;
        verified.body().validate()?;
        Ok(Self {
            signer: *verified.signer(),
            body: verified.into_body(),
        })
    }

    #[must_use]
    pub fn signer(&self) -> &KeyId {
        &self.signer
    }

    #[must_use]
    pub fn body(&self) -> &ReservationReceipt {
        &self.body
    }

    #[must_use]
    pub fn receipt_id(&self) -> &str {
        &self.body.receipt_id
    }

    #[must_use]
    pub fn reserved_amount(&self) -> &MonetaryAmount {
        &self.body.reserved_amount
    }
}

/// Trusted host policy designating which Capability key may issue offers
/// for a seller's Subject identity. Supply this independently of the ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SellerCapabilityBinding {
    pub seller: KeyId,
    pub issuer: KeyId,
}

impl SellerCapabilityBinding {
    /// The Subject must be the authenticated finding issuer or the
    /// delegate named in its verified seller authorization.
    pub fn verify_for_finding(
        &self,
        finding_issuer: &KeyId,
        authorized_seller: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), BiddingError> {
        if &self.issuer == finding_issuer || &self.issuer == authorized_seller {
            return Err(BiddingError::AuthorityMismatch);
        }
        let expected = if &self.seller == finding_issuer {
            finding_issuer
        } else {
            authorized_seller
        };
        self.verify(expected, keys)
    }

    pub fn verify(
        &self,
        expected_seller: &KeyId,
        keys: &dyn RoleKeyResolver,
    ) -> Result<(), BiddingError> {
        if &self.seller != expected_seller || self.seller == self.issuer {
            return Err(BiddingError::AuthorityMismatch);
        }
        for (role, id) in [
            (AuthorityRole::Subject, self.seller),
            (AuthorityRole::Capability, self.issuer),
        ] {
            enrolled_key(keys, role, &id)
                .map_err(|error| verification_error(error, BiddingError::AuthorityMismatch))?;
        }
        Ok(())
    }
}

/// Parameters the provider supplies when minting a token under a bid.
#[derive(Clone)]
pub struct BidMintContext<'a> {
    /// The listing (plus pricing hint, publisher, freshness) the provider
    /// is offering.
    pub listing: &'a Listing,
    /// Seller's designated Capability signer for both the token and the ask.
    pub issuer: &'a RoleSigner,
    /// Independently authorized seller Capability identity.
    pub issuer_id: KeyId,
    /// Authorized Subject signer for both listing and pricing.
    pub listing_signer: KeyId,
    /// Authenticated buyer Subject identity.
    pub agent_subject: KeyId,
    /// Untrusted key material for the buyer and listing Subject pins.
    pub side_keys: &'a KeySet,
    /// Opaque, unique token id (the caller supplies UUIDv7-style ids).
    pub token_id: String,
    /// Unix seconds when the provider evaluates the bid. Used as the
    /// `issued_at` on the ask and the minted token.
    pub now: u64,
    /// Provider-authored constraints signed into the minted grant. The
    /// buyer's bid cannot request or alter these; delivery-committed asks
    /// carry their digest and purchase bindings here.
    pub grant_constraints: Vec<Constraint>,
    /// Whether the minted grant demands a DPoP proof-of-possession on
    /// every invocation.
    pub dpop_required: Option<bool>,
}

/// Execute the bid/ask flow: validate the request, apply fail-closed checks
/// against the resolved listing, mint a capability token, and return a
/// signed ask response.
pub fn bid(
    request: &SignedBidRequest,
    context: BidMintContext<'_>,
) -> Result<SignedAskResponse, BiddingError> {
    if request.signer != context.agent_subject {
        return Err(BiddingError::BidSignerNotAgentSubject);
    }
    let verified_bid = request
        .clone()
        .verify_as(&context.agent_subject, context.side_keys)
        .map_err(|error| verification_error(error, BiddingError::BidSignatureInvalid))?;
    let request = verified_bid.body();
    request.validate()?;
    if context.now < request.issued_at {
        return Err(BiddingError::WindowOutOfBounds);
    }
    let bid_digest = verified_bid.body_ref();
    let listing = context.listing;
    let verified_listing = listing
        .listing
        .clone()
        .verify_as(&context.listing_signer, context.side_keys)
        .map_err(|error| verification_error(error, BiddingError::ListingSignatureInvalid))?;
    let verified_hint = listing
        .pricing
        .clone()
        .verify_as(&context.listing_signer, context.side_keys)
        .map_err(|error| verification_error(error, BiddingError::PricingSignatureInvalid))?;
    let artifact = verified_listing.body();
    let hint = verified_hint.body();
    artifact.validate().map_err(invalid_request)?;
    hint.validate().map_err(invalid_request)?;
    listing.freshness.validate().map_err(invalid_request)?;

    // Identity checks: bid must reference this listing.
    if artifact.listing_id != request.listing_id {
        return Err(BiddingError::ListingMismatch);
    }
    if hint.listing_id != artifact.listing_id {
        return Err(BiddingError::ListingMismatch);
    }
    if normalize_namespace(&hint.namespace) != normalize_namespace(&artifact.namespace) {
        return Err(BiddingError::ListingMismatch);
    }
    if hint.provider_operator_id != listing.publisher.operator_id
        || hint.provider_operator_id != artifact.namespace_ownership.owner_id
        || context.listing_signer != artifact.namespace_ownership.signer
        || context.issuer_id == context.listing_signer
        || context.issuer_id == context.agent_subject
    {
        return Err(BiddingError::AuthorityMismatch);
    }
    if context.issuer.role() != AuthorityRole::Capability {
        return Err(BiddingError::SigningRoleMismatch);
    }
    let issuer = context
        .issuer
        .public_key()
        .map_err(|_| BiddingError::UnresolvedSigner)?;
    if issuer.id() != context.issuer_id {
        return Err(BiddingError::AuthorityMismatch);
    }

    // Fail-closed: revoked/retired/suspended listings can never be minted.
    if !matches!(artifact.status, GenericListingStatus::Active) {
        return Err(BiddingError::ListingNotActive);
    }
    if !listing.is_admissible_at(context.now)
        || context.now < artifact.published_at
        || artifact.expires_at.is_some_and(|end| context.now >= end)
        || context.now < listing.freshness.generated_at
        || context.now > listing.freshness.valid_until
        || context.now.saturating_sub(listing.freshness.generated_at)
            > listing.freshness.max_age_secs
    {
        // Decide which fail-closed reason applies so callers can discriminate.
        if !hint.is_live_at(context.now) {
            return Err(BiddingError::PricingExpired);
        }
        return Err(BiddingError::ListingStale);
    }

    let advertised_price = &hint.price_per_call;
    if advertised_price.currency != request.max_price_per_call.currency {
        return Err(BiddingError::CurrencyMismatch);
    }
    if request.max_price_per_call.units < advertised_price.units {
        return Err(BiddingError::BidCeilingTooLow);
    }
    if !capability_scope_covers(
        &request.requested_scope.capability_scope_prefix,
        &hint.capability_scope,
    ) {
        return Err(BiddingError::ScopeOutsideListing);
    }
    if request.requested_scope.server_id != artifact.subject.actor_id {
        return Err(BiddingError::ScopeOutsideListing);
    }

    let issued_at = context.now;
    let expires_at = issued_at
        .checked_add(request.window_seconds)
        .ok_or(BiddingError::WindowOutOfBounds)?;

    // Mint a scoped capability token.
    let token_body = CapabilityTokenBody {
        id: context.token_id,
        issuer: context.issuer_id,
        subject: context.agent_subject,
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: artifact.subject.actor_id.clone(),
                tool_name: request.requested_scope.tool_name.clone(),
                operations: vec![Operation::Invoke],
                constraints: context.grant_constraints,
                max_invocations: request.requested_scope.max_invocations,
                max_cost_per_invocation: Some(advertised_price.clone()),
                max_total_cost: match request.requested_scope.max_invocations {
                    Some(count) => Some(MonetaryAmount {
                        units: advertised_price
                            .units
                            .checked_mul(u64::from(count))
                            .ok_or(BiddingError::TotalCostOverflow)?,
                        currency: advertised_price.currency.clone(),
                    }),
                    None => None,
                },
                dpop_required: context.dpop_required,
            }],
            resource_grants: Vec::new(),
            prompt_grants: Vec::new(),
        },
        issued_at,
        expires_at,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(token_body, context.issuer)
        .map_err(|error| verification_error(error, BiddingError::TokenSignatureInvalid))?;
    if token.issuer != context.issuer_id {
        return Err(BiddingError::AuthorityMismatch);
    }

    let ask = AskResponse {
        schema: ASK_RESPONSE_SCHEMA.to_string(),
        listing_id: artifact.listing_id.clone(),
        agent_id: request.agent_id.clone(),
        bid_digest,
        quoted_price: advertised_price.clone(),
        token_offer: token,
        issued_at,
        expires_at,
    };
    let signed = SignedAskResponse::sign(ask, context.issuer)
        .map_err(|error| verification_error(error, BiddingError::AskSignatureInvalid))?;
    // A rotating backend may report a new key between token and ask.
    if signed.signer != context.issuer_id {
        return Err(BiddingError::AuthorityMismatch);
    }
    Ok(signed)
}

/// Check the original signatures, buyer, window and reserved amount.
/// The v1 carrier cannot safely authorize an acceptance. No buyer signing
/// call is made while the missing purchase evidence remains unresolved.
pub fn accept(
    ask: &SignedAskResponse,
    reservation: &VerifiedReservationReceipt,
    acceptor: &RoleSigner,
    accepted_at: u64,
    expected_issuer: &KeyId,
    side_keys: &KeySet,
) -> Result<SignedAcceptedBid, BiddingError> {
    let verified = ask
        .clone()
        .verify_as(expected_issuer, side_keys)
        .map_err(|error| verification_error(error, BiddingError::AskSignatureInvalid))?;
    let ask = verified.body();
    if ask.schema != ASK_RESPONSE_SCHEMA {
        return Err(invalid_request(format!(
            "unsupported ask response schema: {}",
            ask.schema
        )));
    }
    let token = &ask.token_offer;
    if &token.issuer != expected_issuer || token.subject == token.issuer {
        return Err(BiddingError::AuthorityMismatch);
    }
    let issuer = side_keys
        .get(expected_issuer)
        .ok_or(BiddingError::UnresolvedSigner)?;
    // The bid path mints direct tokens. A delegated token would require
    // authenticated lineage beyond verification of the outer signature.
    if !token.delegation_chain.is_empty() || !matches!(token.verify_signature(issuer), Ok(true)) {
        return Err(BiddingError::TokenSignatureInvalid);
    }
    if token.issued_at > ask.issued_at || token.expires_at < ask.expires_at {
        return Err(BiddingError::WindowOutOfBounds);
    }
    if accepted_at < ask.issued_at {
        return Err(invalid_request(
            "accepted_at must not precede ask issued_at",
        ));
    }
    if accepted_at >= ask.expires_at {
        return Err(BiddingError::PricingExpired);
    }
    if acceptor.role() != AuthorityRole::Subject {
        return Err(BiddingError::SigningRoleMismatch);
    }
    let buyer = acceptor
        .public_key()
        .map_err(|_| BiddingError::UnresolvedSigner)?;
    if buyer.id() != token.subject {
        return Err(BiddingError::AuthorityMismatch);
    }
    let required = token_offer_total_liability(ask)?;
    let receipt = reservation.body();
    if reservation.signer() == expected_issuer
        || *reservation.signer() == token.subject
        || receipt.agent_id != ask.agent_id
        || receipt.listing_id != ask.listing_id
        || receipt.reserved_amount.currency != required.currency
        || receipt.reserved_amount.units < required.units
    {
        return Err(BiddingError::ReservationReceiptInvalid);
    }

    // S-3. The ask body embeds a signed token, so even its body reference
    // would commit to signature bytes. A reservation alone also lacks
    // authenticated time, status, buyer acceptance and payer consent.
    Err(BiddingError::PurchaseEvidenceUnavailable)
}

fn token_offer_total_liability(ask: &AskResponse) -> Result<MonetaryAmount, BiddingError> {
    let mut total_units = 0_u64;
    for grant in &ask.token_offer.scope.grants {
        let Some(max_total_cost) = grant.max_total_cost.as_ref() else {
            return Err(BiddingError::ReservationReceiptInvalid);
        };
        if max_total_cost.currency != ask.quoted_price.currency {
            return Err(BiddingError::ReservationReceiptInvalid);
        }
        total_units = total_units
            .checked_add(max_total_cost.units)
            .ok_or(BiddingError::TotalCostOverflow)?;
    }
    if total_units == 0 {
        return Err(BiddingError::ReservationReceiptInvalid);
    }
    Ok(MonetaryAmount {
        units: total_units,
        currency: ask.quoted_price.currency.clone(),
    })
}

pub(crate) fn capability_scope_covers(candidate: &str, advertised: &str) -> bool {
    let candidate_segments: Vec<&str> = candidate.split(':').collect();
    let advertised_segments: Vec<&str> = advertised.split(':').collect();
    if candidate_segments.iter().any(|segment| segment.is_empty())
        || advertised_segments.iter().any(|segment| segment.is_empty())
    {
        return false;
    }
    if advertised_segments.len() > candidate_segments.len() {
        return false;
    }
    advertised_segments
        .iter()
        .zip(candidate_segments.iter())
        .all(|(expected, actual)| expected == actual)
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[cfg(test)]
mod tests;

impl chio_core_types::receipt::lineage::SignedExportPayload for AcceptedBid {
    const SCHEMA_ID: &'static str = ACCEPTED_BID_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for AskResponse {
    const SCHEMA_ID: &'static str = ASK_RESPONSE_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for BidRequest {
    const SCHEMA_ID: &'static str = BID_REQUEST_SCHEMA;
}

impl chio_core_types::receipt::lineage::SignedExportPayload for ReservationReceipt {
    const SCHEMA_ID: &'static str = RESERVATION_RECEIPT_SCHEMA;
}
