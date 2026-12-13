use super::*;

fn flip_one_bit(signature: &mut crypto::Signature) {
    let mut bytes = *signature.as_bytes();
    bytes[0] ^= 1;
    *signature = require_ok(
        crypto::Signature::from_bytes(&bytes),
        "same signature length",
    );
}

#[test]
fn no_identifier_depends_on_signature_bytes() {
    fn check<T: SignedExportPayload + Clone>(
        original: &SignedExportEnvelope<T>,
        id: fn(&T) -> &str,
    ) {
        let verified = require_ok(original.clone().verify(role_keys()), T::SCHEMA_ID);
        let mut damaged = original.clone();
        flip_one_bit(&mut damaged.signature);
        assert_eq!(id(&damaged.body), id(verified.body()), "{}", T::SCHEMA_ID);
        assert_eq!(
            require_ok(damaged.body_ref(), T::SCHEMA_ID),
            verified.body_ref(),
            "{}",
            T::SCHEMA_ID
        );
        check_error(
            verify_signed_artifact(&damaged, T::SCHEMA_ID, role_keys()),
            MarketErrorCode::SignatureInvalid,
            T::SCHEMA_ID,
        );
    }

    let f = sample_market_fixtures();
    check(&signed_provider(), |b| &b.provider_record_id);
    check(&f.quote_response.body.quote_request, |b| {
        &b.quote_request_id
    });
    check(&f.quote_response, |b| &b.quote_response_id);
    check(&f.pricing_authority, |b| &b.authority_id);
    check(&f.placement, |b| &b.placement_id);
    check(&f.bound_coverage, |b| &b.bound_coverage_id);
    check(&sign_export(sample_auto_bind_decision()), |b| {
        &b.decision_id
    });
    check(&f.claim_package, |b| &b.claim_id);
    check(&f.claim_response, |b| &b.claim_response_id);
    check(&f.claim_dispute, |b| &b.dispute_id);
    check(&f.claim_adjudication, |b| &b.adjudication_id);
    check(&f.payout_instruction, |b| &b.payout_instruction_id);
    check(&f.payout_receipt, |b| &b.payout_receipt_id);
    check(&f.settlement_instruction, |b| &b.settlement_instruction_id);
    check(&f.settlement_receipt, |b| &b.settlement_receipt_id);
}

// Reissue every ancestor on just one branch. The other copies of the same
// statements remain unchanged, so all three auto-bind comparisons matter.
fn reissue_response(
    response: &SignedLiabilityQuoteResponse,
    edit: impl FnOnce(&mut credit::CreditProviderRiskPackage),
) -> SignedLiabilityQuoteResponse {
    let mut response = response.body.clone();
    let mut request = response.quote_request.body;
    let mut risk = request.risk_package.body;
    edit(&mut risk);
    request.risk_package = sign_export(risk);
    response.quote_request = sign_export(request);
    sign_export(response)
}

#[test]
fn auto_bind_accepts_independently_renewed_evidence_through_bound_coverage() {
    let mut decision = sample_auto_bind_decision();
    decision.quote_response = reissue_response(&decision.quote_response, |risk| {
        risk.exposure = sign_export(risk.exposure.body.clone());
    });
    let mut coverage = require_some(decision.bound_coverage.take(), "bound coverage").body;
    let mut placement = coverage.placement.body;
    placement.quote_response = reissue_response(&placement.quote_response, |risk| {
        risk.scorecard = sign_export(risk.scorecard.body.clone());
    });
    coverage.placement = sign_export(placement);
    decision.bound_coverage = Some(sign_export(coverage));
    let verified = require_ok(sign_export(decision).verify(role_keys()), "signed decision");
    require_ok(verified.body().validate(role_keys()), "renewed statements");
}

#[test]
fn auto_bind_rechecks_deep_evidence_before_comparing_statements() {
    let decision = sample_auto_bind_decision();
    let other = new_signer(AuthorityRole::TrustServiceAttestation);
    let enrolled = additional_pin(&other);
    let wrong_role = require_ok(
        DisjointRoleKeys::from_pins(
            pins().chain([(AuthorityRole::Capability, public_key(&other))]),
        ),
        "alternate scorecard key enrolled only for capability",
    );
    let check = |response, keys: &dyn RoleKeyResolver, code| {
        let mut changed = decision.clone();
        changed.quote_response = response;
        let verified = require_ok(sign_export(changed).verify(keys), "signed decision");
        check_error(
            verified.body().validate(keys),
            code,
            credit::CREDIT_SCORECARD_SCHEMA,
        );
    };

    let other_issuer = reissue_response(&decision.quote_response, |risk| {
        risk.scorecard = require_ok(
            SignedExportEnvelope::sign(risk.scorecard.body.clone(), &other),
            "second scorecard issuer",
        );
    });
    check(
        other_issuer.clone(),
        &wrong_role,
        MarketErrorCode::AuthorityUntrusted,
    );
    check(other_issuer, &enrolled, MarketErrorCode::BindingMismatch);
    let changed_body = reissue_response(&decision.quote_response, |risk| {
        risk.scorecard.body.generated_at += 1;
        risk.scorecard = sign_export(risk.scorecard.body.clone());
    });
    check(changed_body, role_keys(), MarketErrorCode::BindingMismatch);
    let damaged = reissue_response(&decision.quote_response, |risk| {
        flip_one_bit(&mut risk.scorecard.signature);
    });
    check(damaged, role_keys(), MarketErrorCode::SignatureInvalid);
}
