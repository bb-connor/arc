use super::test_support::{wire, Fixture, TestResult};
use super::{CapabilityToken, PurchaseVerificationError as Error, SignedExportEnvelope};
use crate::bidding::{
    SignedAcceptedBid, SignedAskResponse, SignedBidRequest, SignedReservationReceipt,
};
use crate::capability::scope::Constraint;
use crate::crypto::Signer;
use crate::listing::SignedListingPricingHint;
use proptest::prelude::*;

#[test]
fn ask_signed_by_a_key_other_than_the_finding_issuer_or_authorized_seller_is_refused() -> TestResult
{
    let f = Fixture::new()?;
    let mut context = f.context()?;
    f.check(&context, &f.ask.body.token_offer)?;
    // The substitute is enrolled for Capability and signs both statements.
    // It lacks this particular seller's designation.
    let mut body = f.token_body.clone();
    body.issuer = f.other_issuer.public_key()?.id();
    let mut ask = f.ask.body.clone();
    ask.token_offer = CapabilityToken::sign(body, &f.other_issuer)?;
    let wrong = SignedAskResponse::sign(ask, &f.other_issuer)?;
    wrong.clone().verify(f.authorities.keys.as_ref())?;
    context.ask_response_envelope_json = wire(&wrong)?;
    context.token_offer_json = wire(&wrong.body.token_offer)?;
    assert_eq!(
        f.check(&context, &wrong.body.token_offer),
        Err(Error::UnauthorizedIssuer)
    );
    // A correctly signed outer ask cannot authorize an unrelated issuer.
    context.ask_response_envelope_json =
        wire(&SignedAskResponse::sign(wrong.body.clone(), &f.issuer)?)?;
    assert_eq!(
        f.check(&context, &wrong.body.token_offer),
        Err(Error::HandshakeBinding("ask_issuer"))
    );
    Ok(())
}

#[test]
fn bid_signed_by_a_key_other_than_the_token_subject_is_refused() -> TestResult {
    let f = Fixture::new()?;
    let mut context = f.context()?;
    let token = &f.ask.body.token_offer;
    f.check(&context, token)?;
    let wrong = SignedBidRequest::sign(f.bid.body.clone(), &f.publisher)?;
    wrong.clone().verify(f.authorities.keys.as_ref())?;
    context.bid_request_envelope_json = wire(&wrong)?;
    assert_eq!(
        f.check(&context, token),
        Err(Error::SignerMismatch("bid_request"))
    );
    context.bid_request_envelope_json = wire(&f.bid)?;
    context.accepted_bid_envelope_json = wire(&SignedAcceptedBid::sign(
        f.accepted.body.clone(),
        &f.publisher,
    )?)?;
    assert_eq!(
        f.check(&context, token),
        Err(Error::SignerMismatch("accepted_bid"))
    );
    Ok(())
}

#[test]
fn reservation_from_an_unpinned_purchase_authority_is_refused() -> TestResult {
    let mut f = Fixture::new()?;
    let mut context = f.context()?;
    let token = &f.ask.body.token_offer;
    f.check(&context, token)?;
    let wrong = SignedReservationReceipt::sign(f.reservation.body.clone(), &f.other_pool)?;
    wrong.clone().verify(f.authorities.keys.as_ref())?;
    context.reservation_receipt_envelope_json = wire(&wrong)?;
    assert_eq!(f.check(&context, token), Err(Error::ReservationReceipt));
    context.reservation_receipt_envelope_json = wire(&f.reservation)?;
    f.authorities.reservation_authority.key = f.authorities.purchase_authority.key;
    assert_eq!(
        f.check(&context, token),
        Err(Error::PurchaseAuthorityMismatch)
    );
    Ok(())
}

#[test]
fn enrolled_subject_cannot_replace_the_admitted_pricing_signer() -> TestResult {
    let f = Fixture::new()?;
    let mut context = f.context()?;
    let token = &f.ask.body.token_offer;
    f.check(&context, token)?;
    context.pricing_hint_envelope_json = wire(&SignedListingPricingHint::sign(
        f.pricing.body.clone(),
        &f.buyer,
    )?)?;
    assert_eq!(
        f.check(&context, token),
        Err(Error::SignerMismatch("pricing_hint"))
    );
    Ok(())
}

#[test]
fn independently_authenticated_caller_must_match_the_signed_buyer() -> TestResult {
    let mut f = Fixture::new()?;
    let context = f.context()?;
    let token = &f.ask.body.token_offer;
    f.check(&context, token)?;
    f.token_body.subject = f.publisher.public_key()?.id();
    assert_eq!(
        f.check(&context, token),
        Err(Error::HandshakeBinding("buyer"))
    );
    Ok(())
}

#[test]
fn authentic_outer_ask_does_not_validate_a_bad_inner_token_signature() -> TestResult {
    let f = Fixture::new()?;
    let mut context = f.context()?;
    let mut ask = f.ask.body.clone();
    f.check(&context, &ask.token_offer)?;
    let mut other = f.token_body.clone();
    other.id.push_str("-other");
    ask.token_offer.signature = CapabilityToken::sign(other, &f.issuer)?.signature;
    context.token_offer_json = wire(&ask.token_offer)?;
    context.ask_response_envelope_json = wire(&SignedAskResponse::sign(ask.clone(), &f.issuer)?)?;
    assert_eq!(
        f.check(&context, &ask.token_offer),
        Err(Error::EnvelopeSignature("token_offer"))
    );
    Ok(())
}

#[test]
fn signed_bid_reference_is_stable_across_signatures_but_pins_the_signer() -> TestResult {
    let f = Fixture::new()?;
    let mut context = f.context()?;
    let same = SignedBidRequest::sign(f.bid.body.clone(), &f.buyer)?;
    let other = SignedBidRequest::sign(f.bid.body.clone(), &f.publisher)?;
    assert_eq!(same.body_ref()?, f.ask.body.bid_digest);
    assert_ne!(other.body_ref()?, f.ask.body.bid_digest);
    context.bid_request_envelope_json = wire(&same)?;
    f.check(&context, &f.ask.body.token_offer)?;
    Ok(())
}

// Exercise every price and identity in every sample. Re-sign at the
// legitimate key so the checks must detect broken links, not bad crypto.
fn tamper(units: u64, alternate: String, currency: String) -> TestResult {
    let f = Fixture::new()?;
    let context = f.context()?;
    let token = &f.ask.body.token_offer;
    f.check(&context, token)?;
    macro_rules! change {
        ($member:ident, $envelope:ident, $signer:ident, $($field:ident).+, $value:expr, $error:expr) => {{
            let mut candidate = context.clone();
            let mut body = f.$envelope.body.clone();
            body.$($field).+ = $value;
            let changed = SignedExportEnvelope::sign(body, &f.$signer)?;
            candidate.$member = wire(&changed)?;
            assert_eq!(f.check(&candidate, token), Err($error), "{}.{}", stringify!($envelope), stringify!($($field).+));
        }};
    }
    change!(
        listing_envelope_json,
        listing,
        publisher,
        listing_id,
        alternate.clone(),
        Error::AdmissionBindingMismatch("listing")
    );
    change!(
        pricing_hint_envelope_json,
        pricing,
        publisher,
        listing_id,
        alternate.clone(),
        Error::AdmissionBindingMismatch("pricing_hint")
    );
    change!(
        pricing_hint_envelope_json,
        pricing,
        publisher,
        capability_scope,
        format!("finding:{alternate}"),
        Error::AdmissionBindingMismatch("pricing_hint")
    );
    change!(
        pricing_hint_envelope_json,
        pricing,
        publisher,
        price_per_call.units,
        units,
        Error::AdmissionBindingMismatch("pricing_hint")
    );
    change!(
        pricing_hint_envelope_json,
        pricing,
        publisher,
        price_per_call.currency,
        currency.clone(),
        Error::AdmissionBindingMismatch("pricing_hint")
    );
    change!(
        bid_request_envelope_json,
        bid,
        buyer,
        listing_id,
        alternate.clone(),
        Error::HandshakeBinding("bid_request")
    );
    change!(
        bid_request_envelope_json,
        bid,
        buyer,
        requested_scope.capability_scope_prefix,
        format!("finding:{alternate}"),
        Error::HandshakeBinding("bid_request")
    );
    change!(
        bid_request_envelope_json,
        bid,
        buyer,
        max_price_per_call.units,
        units,
        Error::HandshakeBinding("bid_request")
    );
    change!(
        bid_request_envelope_json,
        bid,
        buyer,
        max_price_per_call.currency,
        currency.clone(),
        Error::HandshakeBinding("bid_request")
    );
    change!(
        ask_response_envelope_json,
        ask,
        issuer,
        listing_id,
        alternate.clone(),
        Error::HandshakeBinding("token_grant")
    );
    change!(
        ask_response_envelope_json,
        ask,
        issuer,
        quoted_price.units,
        units,
        Error::HandshakeBinding("token_grant")
    );
    change!(
        ask_response_envelope_json,
        ask,
        issuer,
        quoted_price.currency,
        currency.clone(),
        Error::HandshakeBinding("token_grant")
    );
    change!(
        accepted_bid_envelope_json,
        accepted,
        buyer,
        listing_id,
        alternate.clone(),
        Error::HandshakeBinding("accepted_bid")
    );
    change!(
        accepted_bid_envelope_json,
        accepted,
        buyer,
        token_id,
        alternate.clone(),
        Error::HandshakeBinding("accepted_bid")
    );
    change!(
        accepted_bid_envelope_json,
        accepted,
        buyer,
        quoted_price.units,
        units,
        Error::HandshakeBinding("accepted_bid")
    );
    change!(
        accepted_bid_envelope_json,
        accepted,
        buyer,
        quoted_price.currency,
        currency.clone(),
        Error::HandshakeBinding("accepted_bid")
    );
    change!(
        reservation_receipt_envelope_json,
        reservation,
        pool,
        listing_id,
        alternate.clone(),
        Error::ReservationBinding("listing")
    );
    change!(
        reservation_receipt_envelope_json,
        reservation,
        pool,
        reserved_amount.units,
        units,
        Error::ReservationBinding("amount")
    );
    change!(
        reservation_receipt_envelope_json,
        reservation,
        pool,
        reserved_amount.currency,
        currency.clone(),
        Error::ReservationBinding("amount")
    );

    // Update all three copies of the signed token in concert. A token-only
    // byte comparison would accept these mutations.
    for member in [
        "id",
        "finding",
        "listing",
        "per_call",
        "total",
        "per_currency",
        "total_currency",
    ] {
        let mut body = f.token_body.clone();
        let grant = body.scope.grants.first_mut().ok_or("missing grant")?;
        let expected = match member {
            "id" => {
                body.id = alternate.clone();
                Error::HandshakeBinding("accepted_bid")
            }
            "finding" | "listing" => {
                let Some(Constraint::RequireFindingPurchase(marker)) = grant.constraints.last_mut()
                else {
                    return Err("missing purchase marker".into());
                };
                if member == "finding" {
                    marker.finding_id = alternate.clone();
                } else {
                    marker.listing_id = alternate.clone();
                }
                Error::HandshakeBinding("token_constraints")
            }
            _ => {
                let amount = if member.starts_with("per_") {
                    grant.max_cost_per_invocation.as_mut()
                } else {
                    grant.max_total_cost.as_mut()
                }
                .ok_or("missing ceiling")?;
                if member.ends_with("currency") {
                    amount.currency = currency.clone();
                } else {
                    amount.units = units;
                }
                Error::HandshakeBinding("token_grant")
            }
        };
        let mut ask = f.ask.body.clone();
        ask.token_offer = CapabilityToken::sign(body, &f.issuer)?;
        let mut candidate = context.clone();
        candidate.token_offer_json = wire(&ask.token_offer)?;
        candidate.ask_response_envelope_json =
            wire(&SignedAskResponse::sign(ask.clone(), &f.issuer)?)?;
        assert_eq!(
            f.check(&candidate, &ask.token_offer),
            Err(expected),
            "{member}"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn tampering_with_price_or_good_identity_anywhere_in_the_purchase_chain_is_refused(
        units in 51_u64..1_000_000,
        alternate in "[0-9a-f]{63}a",
        currency in "[A-TV-Z][A-Z]{2}",
    ) {
        tamper(units, alternate, currency).map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}
