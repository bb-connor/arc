//! Reconfirm the originals covered by the independently pinned admission.

use super::{
    checked_export, enrolled_key, parse_member, AuthorityRole, PurchaseVerificationAuthorities,
    PurchaseVerificationError as Error, SignedBodyRef, VerifiedExport,
};
use crate::listing::{
    normalize_namespace, GenericListingStatus, ListingPricingHint, SignedGenericListing,
    SignedListingPricingHint,
};
use chio_finding::{
    verify_signed_bond_backing, verify_signed_market_terms, verify_signed_profile,
    verify_signed_verifier_report, FindingAdmission, FindingPayee, FindingPurchaseContext,
    FindingSellerAuthorization, SignedFindingBondBacking, SignedFindingChallengeVerifierProfile,
    SignedFindingMarketTerms, SignedFindingVerifierReport,
};

pub(super) struct Goods<'a> {
    pub listing_ref: SignedBodyRef,
    pub pricing_hint_ref: SignedBodyRef,
    pub listing_id: &'a str,
    pub finding_id: &'a str,
    pub server_id: &'a str,
    pub publisher_operator_id: &'a str,
    pub capability_scope: &'a str,
}

pub(super) fn verify_goods(
    context: &FindingPurchaseContext,
    expected: &Goods<'_>,
    authorities: &PurchaseVerificationAuthorities,
) -> Result<VerifiedExport<ListingPricingHint>, Error> {
    let keys = authorities.keys.as_ref();
    let listing: SignedGenericListing = parse_member(&context.listing_envelope_json, "listing")?;
    let listing = checked_export(listing, &authorities.listing_signer, keys, "listing")?;
    if listing.body_ref() != expected.listing_ref {
        return Err(Error::AdmissionBindingMismatch("listing"));
    }
    let listing = listing.body();
    listing.validate().map_err(|_| Error::Member("listing"))?;
    if listing.status != GenericListingStatus::Active
        || listing.namespace_ownership.signer != authorities.listing_signer
        || listing.namespace_ownership.owner_id != expected.publisher_operator_id
        || listing.listing_id != expected.listing_id
        || listing.subject.actor_id != expected.server_id
    {
        return Err(Error::AdmissionBindingMismatch("listing_identity"));
    }

    let hint: SignedListingPricingHint =
        parse_member(&context.pricing_hint_envelope_json, "pricing_hint")?;
    let hint = checked_export(hint, &authorities.listing_signer, keys, "pricing_hint")?;
    if hint.body_ref() != expected.pricing_hint_ref {
        return Err(Error::AdmissionBindingMismatch("pricing_hint"));
    }
    let pricing = hint.body();
    pricing
        .validate()
        .map_err(|_| Error::Member("pricing_hint"))?;
    if pricing.listing_id != expected.listing_id
        || normalize_namespace(&pricing.namespace) != normalize_namespace(&listing.namespace)
        || pricing.provider_operator_id != expected.publisher_operator_id
        || pricing.capability_scope != expected.capability_scope
        || pricing.capability_scope != format!("finding:{}", expected.finding_id)
    {
        return Err(Error::HandshakeBinding("pricing_scope"));
    }
    Ok(hint)
}

pub(super) fn verify_constituents(
    context: &FindingPurchaseContext,
    admitted: &FindingAdmission,
    sale: &FindingSellerAuthorization,
    authorities: &PurchaseVerificationAuthorities,
) -> Result<VerifiedExport<ListingPricingHint>, Error> {
    let pricing = verify_goods(
        context,
        &Goods {
            listing_ref: admitted.listing_ref,
            pricing_hint_ref: admitted.pricing_hint_ref,
            listing_id: &admitted.listing_id,
            finding_id: &admitted.finding_id,
            server_id: &admitted.server_id,
            publisher_operator_id: &admitted.publisher_operator_id,
            capability_scope: &admitted.capability_scope,
        },
        authorities,
    )?;
    if let FindingPayee::Beneficiary {
        destination,
        currency,
    } = &sale.payee
    {
        if destination != &admitted.payee_destination
            || currency != &pricing.body().price_per_call.currency
        {
            return Err(Error::SellerAuthorizationScope);
        }
    }
    verify_policy_and_report(context, admitted, authorities)?;
    let keys = authorities.keys.as_ref();
    let terms: SignedFindingMarketTerms =
        parse_member(&context.market_terms_envelope_json, "market_terms")?;
    verify_signed_market_terms(&terms, &sale.seller, keys)
        .map_err(|_| Error::EnvelopeSignature("market_terms"))?;
    if terms
        .body_ref()
        .map_err(|_| Error::Member("market_terms"))?
        != admitted.terms_ref
        || terms.body.finding_id != admitted.finding_id
        || terms.body.finding_artifact_ref != admitted.finding_artifact_ref
        || terms.body.listing_id != admitted.listing_id
        || terms.body.verifier_profile_ref != admitted.profile_ref
    {
        return Err(Error::AdmissionBindingMismatch("market_terms"));
    }

    let backing: SignedFindingBondBacking =
        parse_member(&context.seller_backing_envelope_json, "seller_backing")?;
    verify_signed_bond_backing(&backing, &authorities.collateral_authority, keys)
        .map_err(|_| Error::EnvelopeSignature("seller_backing"))?;
    if backing
        .body_ref()
        .map_err(|_| Error::Member("seller_backing"))?
        != admitted.backing_ref
        || backing.body.allocation_id != admitted.backing_allocation_id
        || backing.body.seller != sale.seller
        || backing.body.authorization_ref != admitted.seller_authorization_ref
        || backing.body.finding_id != admitted.finding_id
        || backing.body.listing_id != admitted.listing_id
        || backing.body.terms_ref != admitted.terms_ref
        || backing.body.profile_ref != admitted.profile_ref
        || backing.body.fee_schedule_ref != admitted.fee_schedule_ref
    {
        return Err(Error::AdmissionBindingMismatch("seller_backing"));
    }
    Ok(pricing)
}

fn verify_policy_and_report(
    context: &FindingPurchaseContext,
    admitted: &FindingAdmission,
    authorities: &PurchaseVerificationAuthorities,
) -> Result<(), Error> {
    let keys = authorities.keys.as_ref();
    let profile: SignedFindingChallengeVerifierProfile =
        parse_member(&context.verifier_profile_envelope_json, "verifier_profile")?;
    verify_signed_profile(&profile, &authorities.governance_authority, keys)
        .map_err(|_| Error::EnvelopeSignature("verifier_profile"))?;
    if profile
        .body_ref()
        .map_err(|_| Error::Member("verifier_profile"))?
        != admitted.profile_ref
    {
        return Err(Error::AdmissionBindingMismatch("verifier_profile"));
    }
    // Match the entire policies, including epochs and status references.
    // These references do not establish that either key is still active.
    if admitted.reservation_authority != authorities.reservation_authority
        || admitted.purchase_authority != authorities.purchase_authority
        || admitted.purchase_authority.key == admitted.reservation_authority.key
        || profile.body.reservation_authority != admitted.reservation_authority
        || profile.body.purchase_authority != admitted.purchase_authority
    {
        return Err(Error::PurchaseAuthorityMismatch);
    }
    enrolled_key(
        keys,
        AuthorityRole::Subject,
        &authorities.purchase_authority.key,
    )
    .map_err(|_| Error::UnenrolledSigner("purchase_authority"))?;

    let report: SignedFindingVerifierReport =
        parse_member(&context.verifier_report_envelope_json, "verifier_report")?;
    let policy = &profile.body.verifier_report_signer;
    verify_signed_verifier_report(&report, &policy.key, keys)
        .map_err(|_| Error::EnvelopeSignature("verifier_report"))?;
    if report
        .body_ref()
        .map_err(|_| Error::Member("verifier_report"))?
        != admitted.verifier_report_ref
        || report.body.report_id != admitted.verifier_report_id
        || report.body.finding_id != admitted.finding_id
        || report.body.finding_artifact_ref != admitted.finding_artifact_ref
        || report.body.verifier_profile_id != profile.body.profile_id
        || report.body.verifier_profile_ref != admitted.profile_ref
        || report.body.verifier_key_epoch != policy.key_epoch
    {
        return Err(Error::AdmissionBindingMismatch("verifier_report"));
    }
    Ok(())
}
