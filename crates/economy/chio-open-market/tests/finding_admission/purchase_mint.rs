//! Purchase mint and accept bind the delivery grant to the signed finding and committed terms.

use super::*;

pub(crate) fn purchase_mint_context<'a>(
    listing: &'a Listing,
    web: &'a Web,
    agent: &Keypair,
) -> BidMintContext<'a> {
    BidMintContext {
        listing,
        issuer: &web.capability,
        issuer_id: web.seller_capability.issuer,
        listing_signer: web.authority.listing,
        agent_subject: agent.public_key().id(),
        side_keys: &web.side_keys,
        token_id: "finding-token-0002".to_string(),
        now: NOW,
        grant_constraints: Vec::new(),
        dpop_required: None,
    }
}

pub(crate) fn signed_purchase_ask(
    web: &Web,
    resolver: &FiscalResolver<'_>,
    agent: &Keypair,
    price_units: u64,
) -> VerifiedFindingPurchaseAsk {
    let witness =
        verify_finding_admission(&web.admission, &web.context(resolver)).test_expect("admission");
    let expected_scope = format!("finding:{}", web.finding.finding_id);
    let listing = finding_listing_entry(&web.operator, &web.finding, &expected_scope, price_units);
    let request = SignedBidRequest::sign(
        finding_bid_request(&web.finding, price_units),
        &subject(agent),
    )
    .test_expect("sign purchase bid");
    bid_with_finding_purchase(
        &request,
        purchase_mint_context(&listing, web, agent),
        &witness,
        &web.finding,
        web.authority.keys,
    )
    .test_expect("purchase mint")
}

#[test]
fn purchase_mint_authors_the_delivery_committed_grant() {
    with_fiscal(|resolver| {
        let web = base_web();
        let agent = keypair(31);
        let ask = signed_purchase_ask(&web, resolver, &agent, 900);

        let issuer = keypair(23).public_key();
        let keys = KeySet::from_untrusted_keys([issuer.clone()]).test_expect("seller issuer");
        ask.signed_ask()
            .clone()
            .verify_as(&web.seller_capability.issuer, &keys)
            .test_expect("signed purchase ask");
        let token = &ask.body.token_offer;
        assert_eq!(token.issuer, web.seller_capability.issuer);
        assert_eq!(token.subject, id(31));
        assert!(token
            .verify_signature_at(&issuer, NOW)
            .test_expect("verify delivery token"));
        assert_eq!(token.scope.grants.len(), 1);
        let grant = token
            .scope
            .grants
            .first()
            .test_expect("single delivery grant");
        assert_eq!(grant.max_invocations, Some(1));
        assert_eq!(grant.dpop_required, Some(true));
        assert_eq!(grant.constraints.len(), 2);
        assert!(grant.constraints.iter().any(|constraint| matches!(
            constraint,
            chio_open_market::capability::scope::Constraint::OutputDigestSha256(digest)
                if digest == &web.finding.payload_sha256
        )));
        assert!(grant.constraints.iter().any(|constraint| matches!(
            constraint,
            chio_open_market::capability::scope::Constraint::RequireFindingPurchase(marker)
                if marker.finding_id == web.finding.finding_id
                    && marker.listing_id == FINDING_LISTING_ID
        )));
    });
}

#[test]
fn purchase_mint_rejects_a_preoccupied_context_and_bad_cardinality() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let expected_scope = format!("finding:{}", web.finding.finding_id);
        let listing = finding_listing_entry(&web.operator, &web.finding, &expected_scope, 900);
        let agent = keypair(31);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign purchase bid");

        let mut preoccupied = purchase_mint_context(&listing, &web, &agent);
        preoccupied.dpop_required = Some(false);
        assert_eq!(
            bid_with_finding_purchase(
                &request,
                preoccupied,
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::MintContextPreoccupied)
        );

        let mut multi = finding_bid_request(&web.finding, 900);
        multi.requested_scope.max_invocations = Some(2);
        let multi = SignedBidRequest::sign(multi, &subject(&agent)).test_expect("sign multi bid");
        assert_eq!(
            bid_with_finding_purchase(
                &multi,
                purchase_mint_context(&listing, &web, &agent),
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::InvocationCardinality)
        );
    });
}

#[test]
fn purchase_mint_rechecks_finding_liveness_at_the_mint_clock() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let expected_scope = format!("finding:{}", web.finding.finding_id);
        let listing = finding_listing_entry(&web.operator, &web.finding, &expected_scope, 900);
        let agent = keypair(31);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign purchase bid");

        for (mint_now, expected) in [
            (
                web.finding.issued_at - 1,
                FindingAdmissionError::FindingNotYetLive,
            ),
            (
                web.finding.expires_at,
                FindingAdmissionError::FindingExpired,
            ),
        ] {
            let mut context = purchase_mint_context(&listing, &web, &agent);
            context.now = mint_now;
            let result = bid_with_finding_purchase(
                &request,
                context,
                &witness,
                &web.finding,
                web.authority.keys,
            );
            assert_eq!(result.err(), Some(expected), "mint clock {mint_now}");
        }
    });
}

#[test]
fn purchase_mint_rejects_a_modified_signed_finding() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let scope = format!("finding:{}", web.finding.finding_id);
        let listing = finding_listing_entry(&web.operator, &web.finding, &scope, 900);
        let agent = keypair(31);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign purchase bid");
        let mut modified = web.finding.clone();
        modified.payload_sha256 = hex64('f');

        assert!(matches!(
            bid_with_finding_purchase(
                &request,
                purchase_mint_context(&listing, &web, &agent),
                &witness,
                &modified,
                web.authority.keys
            ),
            Err(FindingAdmissionError::FindingArtifact(_))
        ));
    });
}

#[test]
fn purchase_accept_requires_exact_amounts_and_the_committed_profile() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let ask = signed_purchase_ask(&web, resolver, &agent, 900);
        let sign_reservation = |units| verified_reservation(&ask, "reservation-0001", units, 41);
        let exact = sign_reservation(900);
        assert_eq!(ask.body.quoted_price, usd(900));
        assert_eq!(exact.reserved_amount(), &ask.body.quoted_price);
        assert_eq!(exact.receipt_id(), "reservation-0001");
        assert_eq!(
            exact.signer(),
            &witness.admission().reservation_authority.key
        );
        assert_eq!(
            accept_finding_purchase(
                &ask,
                &exact,
                &subject(&agent),
                NOW + 60,
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::Bidding(
                BiddingError::PurchaseEvidenceUnavailable
            )),
            "the committed profile and exact funds cannot substitute for missing consent evidence"
        );

        assert_eq!(
            accept_finding_purchase(
                &ask,
                &sign_reservation(900),
                &subject(&agent),
                witness.expires_at(),
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::AdmissionExpired),
            "an ask cannot outlive the admission that authorized its mint"
        );
        assert_eq!(
            accept_finding_purchase(
                &ask,
                &sign_reservation(900),
                &subject(&agent),
                web.finding.expires_at,
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::FindingExpired),
            "an ask cannot outlive the signed Finding"
        );

        let mut modified = web.finding.clone();
        modified.expires_at = modified.expires_at.saturating_add(1);
        assert!(matches!(
            accept_finding_purchase(
                &ask,
                &sign_reservation(900),
                &subject(&agent),
                NOW + 60,
                &witness,
                &modified,
                web.authority.keys
            ),
            Err(FindingAdmissionError::FindingArtifact(_))
        ));

        assert_eq!(
            accept_finding_purchase(
                &ask,
                &sign_reservation(1_000),
                &subject(&agent),
                NOW + 60,
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::AmountMismatch),
            "an oversized reservation must not mask a mispriced purchase"
        );
    });
}

#[test]
fn purchase_accept_rejects_an_enrolled_reservation_signer_outside_the_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let ask = signed_purchase_ask(&web, resolver, &agent, 900);
        let other = signed_reservation(&ask, "reservation-0002", 900, 42);
        assert_eq!(
            VerifiedReservationReceipt::from_signed(
                &other,
                &witness.admission().reservation_authority.key,
                web.authority.keys,
            )
            .err(),
            Some(BiddingError::ReservationReceiptInvalid)
        );
        let reservation =
            VerifiedReservationReceipt::from_signed(&other, &id(42), web.authority.keys)
                .test_expect("the other FindingPool signer is independently enrolled");
        assert_eq!(
            accept_finding_purchase(
                &ask,
                &reservation,
                &subject(&agent),
                NOW + 60,
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::Bidding(
                BiddingError::ReservationReceiptInvalid
            ))
        );
    });
}
