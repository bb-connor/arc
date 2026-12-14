#[test]
fn activation_rejects_market_terms_before_their_issuance_time() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let mut terms = web.terms.body.clone();
        terms.issued_at = NOW + 1;
        terms.terms_id.clear();
        terms.terms_id = compute_terms_id(&terms).test_expect("future terms id");
        web.terms = SignedFindingMarketTerms::sign(terms, &subject(&web.seller))
            .test_expect("sign future terms");
        web.terms_ref = web.terms.body_ref().test_expect("future terms digest");
        web.admission = signed_admission(&web.venue, &web.finding, &web.bindings());

        let mut context = web.context(resolver);
        context.allocation_snapshot.status = FindingAllocationStatus::Available;
        context.allocation_snapshot.active_admission_id = None;
        assert_eq!(
            verify_finding_admission_for_activation(&web.admission, &context).err(),
            Some(FindingAdmissionError::TermsNotYetLive)
        );
    });
}

#[test]
fn verified_admission_cannot_be_reused_before_issuance() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let listing =
            finding_listing_entry(&web.operator, &web.finding, witness.capability_scope(), 900);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign bid");
        let mut context = purchase_mint_context(&listing, &web, &agent);
        context.now = witness.issued_at().saturating_sub(1);

        assert_eq!(
            bid_with_finding_admission(&request, context, &witness).err(),
            Some(FindingAdmissionError::AdmissionNotYetLive)
        );
    });
}

#[test]
fn purchase_accept_cannot_reuse_admission_before_issuance() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let ask = signed_purchase_ask(&web, resolver, &agent, 900);
        let reservation = verified_reservation(&ask, "reservation-before-admission", 900, 41);

        assert_eq!(
            accept_finding_purchase(
                &ask,
                &reservation,
                &subject(&agent),
                witness.issued_at().saturating_sub(1),
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::AdmissionNotYetLive)
        );
    });
}

#[test]
fn purchase_mint_requires_the_admitted_listing_provider() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let attacker = signer(AuthorityRole::Capability, &keypair(91));
        let listing =
            finding_listing_entry(&web.operator, &web.finding, witness.capability_scope(), 900);
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign bid");

        assert_eq!(
            bid_with_finding_purchase(
                &request,
                BidMintContext {
                    issuer: &attacker,
                    issuer_id: id(91),
                    ..purchase_mint_context(&listing, &web, &agent)
                },
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::ProviderAuthorityMismatch)
        );
    });
}

#[test]
fn purchase_mint_requires_the_seller_authorized_reveal_tool() {
    with_fiscal(|resolver| {
        let web = base_web();
        let witness = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("admission");
        let agent = keypair(31);
        let listing =
            finding_listing_entry(&web.operator, &web.finding, witness.capability_scope(), 900);
        let mut request = finding_bid_request(&web.finding, 900);
        request.requested_scope.tool_name = "delete_finding".to_owned();
        let request =
            SignedBidRequest::sign(request, &subject(&agent)).test_expect("sign wrong-tool bid");

        assert_eq!(
            bid_with_finding_purchase(
                &request,
                purchase_mint_context(&listing, &web, &agent),
                &witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::ProviderToolMismatch)
        );
    });
}

#[test]
fn admission_rejects_a_different_signed_provider_tool_authorization() {
    with_fiscal(|resolver| {
        let web = base_web();
        let mut authorization = web.authorization.body.clone();
        authorization.provider_tool = "delete_finding".to_owned();
        authorization.authorization_id.clear();
        authorization.authorization_id =
            compute_authorization_id(&authorization).test_expect("alternate authorization id");
        let authorization =
            SignedFindingSellerAuthorization::sign(authorization, &subject(&keypair(11)))
                .test_expect("sign alternate authorization");
        let mut context = web.context(resolver);
        context.seller_authorization = &authorization;

        assert_eq!(
            verify_finding_admission(&web.admission, &context).err(),
            Some(FindingAdmissionError::SellerAuthorizationDigestMismatch)
        );
    });
}

#[test]
fn purchase_accept_requires_the_exact_minting_admission() {
    with_fiscal(|resolver| {
        let web = base_web();
        let original = verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("original admission");
        let agent = keypair(31);
        let listing = finding_listing_entry(
            &web.operator,
            &web.finding,
            original.capability_scope(),
            900,
        );
        let request =
            SignedBidRequest::sign(finding_bid_request(&web.finding, 900), &subject(&agent))
                .test_expect("sign purchase bid");
        let ask = bid_with_finding_purchase(
            &request,
            purchase_mint_context(&listing, &web, &agent),
            &original,
            &web.finding,
            web.authority.keys,
        )
        .test_expect("purchase mint");

        let mut replacement_body = web.admission.body.clone();
        replacement_body.metadata_url.push_str("?revision=2");
        replacement_body.admission_id.clear();
        replacement_body.admission_id =
            compute_admission_id(&replacement_body).test_expect("replacement admission id");
        let replacement = SignedFindingAdmission::sign(replacement_body, &subject(&web.venue))
            .test_expect("sign replacement admission");
        let mut replacement_context = web.context(resolver);
        replacement_context.allocation_snapshot.active_admission_id =
            Some(replacement.body.admission_id.clone());
        let replacement_witness = verify_finding_admission(&replacement, &replacement_context)
            .test_expect("replacement admission");

        let reservation = verified_reservation(&ask, "reservation-replacement-admission", 900, 41);

        assert_eq!(
            accept_finding_purchase(
                &ask,
                &reservation,
                &subject(&agent),
                NOW + 60,
                &replacement_witness,
                &web.finding,
                web.authority.keys
            )
            .err(),
            Some(FindingAdmissionError::MintingAdmissionMismatch)
        );
    });
}
