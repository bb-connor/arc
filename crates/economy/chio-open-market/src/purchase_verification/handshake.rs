//! Authenticate each original independently. No digest over a signed token
//! (including an ask body that embeds one) is a purchase identity.

use super::{
    checked_export, enrolled_key, parse_member, AuthorityRole, PurchaseVerificationAuthorities,
    PurchaseVerificationError as Error, PurchaseVerificationInputs,
};
use crate::bidding::{
    capability_scope_covers, AcceptedBid, AskResponse, SignedAcceptedBid, SignedAskResponse,
    SignedBidRequest, SignedReservationReceipt, VerifiedReservationReceipt, ACCEPTED_BID_SCHEMA,
    ASK_RESPONSE_SCHEMA,
};
use crate::canonical_json_bytes;
use crate::capability::scope::{Constraint, FindingSettlementSelector, Operation};
use crate::listing::ListingPricingHint;
use chio_finding::FindingPurchaseContext;

pub(super) fn verify_handshake(
    context: &FindingPurchaseContext,
    inputs: &PurchaseVerificationInputs<'_>,
    authorities: &PurchaseVerificationAuthorities,
    pricing: &ListingPricingHint,
) -> Result<(), Error> {
    let keys = authorities.keys.as_ref();
    let issuer = authorities.seller_capability.issuer;
    let ask: SignedAskResponse = parse_member(&context.ask_response_envelope_json, "ask_response")?;
    if ask.signer != issuer {
        return Err(Error::UnauthorizedIssuer);
    }
    let ask = checked_export(ask, &issuer, keys, "ask_response")?;
    let ask = ask.body();
    let token = &ask.token_offer;
    if token.issuer != issuer {
        return Err(Error::HandshakeBinding("ask_issuer"));
    }
    let pin = enrolled_key(keys, AuthorityRole::Capability, &issuer)
        .map_err(|_| Error::UnenrolledSigner("ask_issuer"))?;
    if !matches!(token.verify_signature(&pin), Ok(true)) {
        return Err(Error::EnvelopeSignature("token_offer"));
    }
    if token.subject != inputs.caller_subject || token.subject == issuer {
        return Err(Error::HandshakeBinding("buyer"));
    }
    if [token.subject, issuer].iter().any(|id| {
        id == &authorities.reservation_authority.key || id == &authorities.purchase_authority.key
    }) || authorities.reservation_authority.key == authorities.purchase_authority.key
    {
        return Err(Error::PurchaseAuthorityMismatch);
    }
    verify_offer(context, inputs, ask, pricing)?;

    let bid: SignedBidRequest = parse_member(&context.bid_request_envelope_json, "bid_request")?;
    let bid = checked_export(bid, &token.subject, keys, "bid_request")?;
    let request = bid.body();
    request
        .validate()
        .map_err(|_| Error::Member("bid_request"))?;
    if bid.body_ref() != ask.bid_digest
        || request.listing_id != ask.listing_id
        || request.agent_id != ask.agent_id
        || request.max_price_per_call.currency != ask.quoted_price.currency
        || request.max_price_per_call.units < ask.quoted_price.units
        || request.requested_scope.max_invocations != Some(1)
        || request.requested_scope.server_id != inputs.server_id
        || request.requested_scope.tool_name != inputs.tool_name
        || !capability_scope_covers(
            &request.requested_scope.capability_scope_prefix,
            &pricing.capability_scope,
        )
        || ask.issued_at < request.issued_at
        || ask.issued_at.checked_add(request.window_seconds) != Some(ask.expires_at)
    {
        return Err(Error::HandshakeBinding("bid_request"));
    }
    let accepted: SignedAcceptedBid =
        parse_member(&context.accepted_bid_envelope_json, "accepted_bid")?;
    let accepted = checked_export(accepted, &token.subject, keys, "accepted_bid")?;
    let accepted = accepted.body();
    if accepted.schema != ACCEPTED_BID_SCHEMA
        || accepted.bid_digest != bid.body_ref()
        || accepted.listing_id != ask.listing_id
        || accepted.agent_id != ask.agent_id
        || accepted.quoted_price != ask.quoted_price
        || accepted.token_id != token.id
        || accepted.token_subject != token.subject
        || accepted.token_expires_at != token.expires_at
        || accepted.accepted_at < ask.issued_at
        || accepted.accepted_at >= ask.expires_at
    {
        return Err(Error::HandshakeBinding("accepted_bid"));
    }
    verify_reservation(context, authorities, ask, accepted)
}

fn verify_offer(
    context: &FindingPurchaseContext,
    inputs: &PurchaseVerificationInputs<'_>,
    ask: &AskResponse,
    pricing: &ListingPricingHint,
) -> Result<(), Error> {
    let token = &ask.token_offer;
    let offered = canonical_json_bytes(token).map_err(|_| Error::Member("token_offer"))?;
    let presented =
        canonical_json_bytes(inputs.capability).map_err(|_| Error::Member("capability"))?;
    // Match the entire original, including its signature. Comparing the
    // canonical bytes directly also rejects ambiguous wire spellings.
    if offered != presented || offered != context.token_offer_json.as_bytes() {
        return Err(Error::TokenByteMismatch);
    }
    let [grant] = token.scope.grants.as_slice() else {
        return Err(Error::HandshakeBinding("token_grant"));
    };
    if ask.schema != ASK_RESPONSE_SCHEMA
        || ask.listing_id != inputs.marker_listing_id
        || ask.quoted_price != pricing.price_per_call
        || ask.issued_at != token.issued_at
        || ask.expires_at != token.expires_at
        || !token.delegation_chain.is_empty()
        || !token.scope.resource_grants.is_empty()
        || !token.scope.prompt_grants.is_empty()
        || grant.server_id != inputs.server_id
        || grant.tool_name != inputs.tool_name
        || grant.operations.as_slice() != [Operation::Invoke]
        || grant.max_invocations != Some(1)
        || grant.dpop_required != Some(true)
        || grant.max_cost_per_invocation.as_ref() != Some(&ask.quoted_price)
        || grant.max_total_cost.as_ref() != Some(&ask.quoted_price)
    {
        return Err(Error::HandshakeBinding("token_grant"));
    }
    let ([Constraint::OutputDigestSha256(digest), Constraint::RequireFindingPurchase(marker)]
    | [Constraint::RequireFindingPurchase(marker), Constraint::OutputDigestSha256(digest)]) =
        grant.constraints.as_slice()
    else {
        return Err(Error::HandshakeBinding("token_constraints"));
    };
    if digest != inputs.expected_output_digest
        || marker.finding_id != inputs.marker_finding_id
        || marker.listing_id != inputs.marker_listing_id
        || marker.settlement != FindingSettlementSelector::LocalReversibleHold
    {
        return Err(Error::HandshakeBinding("token_constraints"));
    }
    Ok(())
}

fn verify_reservation(
    context: &FindingPurchaseContext,
    authorities: &PurchaseVerificationAuthorities,
    ask: &AskResponse,
    accepted: &AcceptedBid,
) -> Result<(), Error> {
    let signed: SignedReservationReceipt = parse_member(
        &context.reservation_receipt_envelope_json,
        "reservation_receipt",
    )?;
    let reservation = VerifiedReservationReceipt::from_signed(
        &signed,
        &authorities.reservation_authority.key,
        authorities.keys.as_ref(),
    )
    .map_err(|_| Error::ReservationReceipt)?;
    let body = reservation.body();
    if body.agent_id != ask.agent_id {
        return Err(Error::ReservationBinding("agent"));
    }
    if body.listing_id != ask.listing_id {
        return Err(Error::ReservationBinding("listing"));
    }
    if body.receipt_id != accepted.bid_receipt_id {
        return Err(Error::ReservationBinding("receipt_id"));
    }
    if body.reserved_amount != ask.quoted_price {
        return Err(Error::ReservationBinding("amount"));
    }
    // Equality can expose inconsistency but cannot authenticate the ask.
    // The caller still refuses the v1 chain for missing independent evidence.
    if body.ask_digest != accepted.ask_digest {
        return Err(Error::ReservationBinding("ask_digest"));
    }
    Ok(())
}
