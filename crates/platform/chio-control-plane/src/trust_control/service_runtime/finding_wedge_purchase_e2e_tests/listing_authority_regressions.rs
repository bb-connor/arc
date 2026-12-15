fn coordinator_with_listing(
    authority: &SqliteAuthorityStore,
    authority_status: Arc<dyn FindingAuthorityStatusResolver>,
    listing: &FindingAuthorityPin,
) -> Result<FindingPurchaseCoordinator, PurchaseCoordinatorError> {
    FindingPurchaseCoordinator::new(
        authority.finding_purchase_store(),
        authority.finding_market_store(),
        authority.admission_operation_store(),
        authority.tool_outcome_store(),
        shared_role_signer(16, AuthorityRole::Subject),
        &public_key(16),
        shared_role_signer(17, AuthorityRole::Subject),
        &public_key(17),
        shared_role_signer(RESERVATION_SEED, AuthorityRole::FindingPool),
        authority_status,
        &authority_pin(37, "authority-status"),
        &market_config().status_feed_operator,
        &market_config().status_feed_service_bond,
        market_config().status_max_epoch_age_secs,
        listing,
        &market_config().venue,
        VENUE_ID,
        market_role_keys(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_reserve_requires_live_listing_authority() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let listing = market_config().listing;
    let revoked = coordinator_with_listing(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            &listing.authority_id,
        )),
        &listing,
    )?;
    assert!(matches!(
        revoked.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "listing",
            ..
        })
    ));

    let mut expired_listing = listing.clone();
    expired_listing.valid_until = now;
    let expired = coordinator_with_listing(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &expired_listing,
    )?;
    assert!(matches!(
        expired.reserve(
            &fixture.exchange.bid,
            &fixture.exchange.ask,
            &fixture.exchange.buyer_signature_hex,
            &fixture.deployment.web.admission,
            &fixture.deployment.web.authorization,
            EXPOSURE_UNITS,
            RESERVATION_TTL_SECS,
            now,
        ),
        Err(PurchaseCoordinatorError::AuthorityLifecycle {
            role: "listing",
            ..
        })
    ));
    assert!(fixture
        .authority
        .finding_purchase_store()
        .get_reservation(&fixture.exchange.reservation_id)?
        .is_none());

    let mut short_lived_listing = listing;
    short_lived_listing.valid_until = now.saturating_add(1);
    let short_lived = coordinator_with_listing(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &short_lived_listing,
    )?;
    short_lived.reserve(
        &fixture.exchange.bid,
        &fixture.exchange.ask,
        &fixture.exchange.buyer_signature_hex,
        &fixture.deployment.web.admission,
        &fixture.deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    let reservation = short_lived.resolve(&fixture.exchange.reservation_id)?;
    assert_eq!(reservation.expires_at, short_lived_listing.valid_until);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_listing_pin_must_be_independent() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    for aliased_listing_pin in [
        authority_pin(16, "purchase-as-listing"),
        authority_pin(17, "failed-delivery-as-listing"),
        authority_pin(37, "authority-status-as-listing"),
        authority_pin(36, "status-operator-as-listing"),
        market_config().venue,
    ] {
        assert!(matches!(
            coordinator_with_listing(
                &fixture.authority,
                Arc::new(TestTerminalAuthorityStatusResolver::live()),
                &aliased_listing_pin,
            ),
            Err(PurchaseCoordinatorError::ListingPin | PurchaseCoordinatorError::VenuePin)
        ));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wedge_purchase_exact_replay_ignores_later_listing_retirement() -> TestResult {
    let fixture = open_reserve_fixture().await?;
    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let first = fixture.reserve_with(&fixture.deployment.web.admission, now)?;
    let listing = market_config().listing;

    let revoked = coordinator_with_listing(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::revoked(
            &listing.authority_id,
        )),
        &listing,
    )?;
    let replay_after_revocation = revoked.reserve(
        &fixture.exchange.bid,
        &fixture.exchange.ask,
        &fixture.exchange.buyer_signature_hex,
        &fixture.deployment.web.admission,
        &fixture.deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay_after_revocation)?
    );

    let mut expired_listing = listing;
    expired_listing.valid_until = now;
    let expired = coordinator_with_listing(
        &fixture.authority,
        Arc::new(TestTerminalAuthorityStatusResolver::live()),
        &expired_listing,
    )?;
    let replay_after_expiry = expired.reserve(
        &fixture.exchange.bid,
        &fixture.exchange.ask,
        &fixture.exchange.buyer_signature_hex,
        &fixture.deployment.web.admission,
        &fixture.deployment.web.authorization,
        EXPOSURE_UNITS,
        RESERVATION_TTL_SECS,
        now,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay_after_expiry)?
    );
    Ok(())
}

/// f2 3.9 (D5): a listing is a `Subject` artifact. The capability role
/// cannot sign one, and a capability key used under another role is outside
/// the seller set even when a namespace record names it.
#[test]
fn listing_signed_by_the_capability_key_is_refused() -> TestResult {
    let web = MarketWeb::build(RevealCase::honest())?;
    const CAPABILITY_SEED: u8 = 70;
    let body = listing_body(key_id(CAPABILITY_SEED), &web.finding)?;
    assert!(SignedGenericListing::sign(
        body.clone(),
        &role_signer(CAPABILITY_SEED, AuthorityRole::Capability),
    )
    .is_err());

    let forged = SignedGenericListing::sign(
        body,
        &role_signer(CAPABILITY_SEED, AuthorityRole::Subject),
    )?;
    let namespace = build_namespace(key_id(CAPABILITY_SEED))?;
    assert!(market_config().verify_listing(&forged, &namespace).is_err());
    Ok(())
}

/// f2 3.7: the owner comes from the authenticated namespace record, never
/// from the listing's own claim. An enrolled party that claims ownership in
/// its own listing body is still refused.
#[test]
fn listing_signed_by_a_key_other_than_the_recorded_namespace_owner_is_refused() -> TestResult {
    let web = MarketWeb::build(RevealCase::honest())?;
    let config = market_config();
    config.verify_listing(&web.listing, &web.namespace)?;

    let other_party = role_signer(BUYER_SEED, AuthorityRole::Subject);
    let claimed = build_listing(&other_party, &web.finding)?;
    assert!(config.verify_listing(&claimed, &web.namespace).is_err());
    Ok(())
}

/// f2 3.9: the listing signer resolves through the venue `Subject`
/// resolver. A key no market configuration enrolls is refused even when a
/// governance-signed namespace record names it.
#[test]
fn listing_signed_by_a_key_outside_the_seller_set_is_refused() -> TestResult {
    let web = MarketWeb::build(RevealCase::honest())?;
    const OUTSIDER_SEED: u8 = 71;
    let listing = build_listing(&role_signer(OUTSIDER_SEED, AuthorityRole::Subject), &web.finding)?;
    let namespace = build_namespace(key_id(OUTSIDER_SEED))?;
    assert!(market_config()
        .verify_listing(&listing, &namespace)
        .is_err());

    // A namespace record no governance authority signed names nothing.
    let unsigned_namespace = SignedGenericNamespace::sign(
        web.namespace.body.clone(),
        &role_signer(72, AuthorityRole::GovernanceAuthority),
    )?;
    assert!(market_config()
        .verify_listing(&web.listing, &unsigned_namespace)
        .is_err());
    Ok(())
}

/// f2 3.9: `compatibility.sourceArtifactBodyDigest` is the source body
/// digest. For a Finding that is its content-addressed id, which excludes
/// the inline signature, so re-signing leaves it unchanged. A digest over
/// the whole signed artifact is refused.
#[test]
fn listing_source_artifact_digest_is_the_source_body_digest() -> TestResult {
    let web = MarketWeb::build(RevealCase::honest())?;
    let body_digest = compute_finding_id(&web.finding)?;
    assert_eq!(
        web.listing.body.compatibility.source_artifact_sha256,
        body_digest
    );
    let mut unsigned = web.finding.clone();
    unsigned.signature = String::new();
    let resigned = sign_finding(unsigned, &role_signer(3, AuthorityRole::Subject))?;
    assert_eq!(compute_finding_id(&resigned)?, body_digest);

    let now = unix_timestamp_now().unwrap_or_else(|error| panic!("trusted fixture clock: {error}"));
    let config = market_config();
    let bundle = operator_recovery_tests::production_operator_bundle(&web);
    bundle.verify_at(&config, now)?;

    let mut whole_artifact = bundle.clone();
    let mut body = web.listing.body.clone();
    body.compatibility.source_artifact_sha256 = digest_of(&web.finding)?;
    whole_artifact.listing.listing = SignedGenericListing::sign(
        body,
        &role_signer(LISTING_SEED, AuthorityRole::Subject),
    )?;
    assert!(matches!(
        whole_artifact.verify_at(&config, now),
        Err(
            crate::trust_control::finding_operator_bundle::FindingOperatorBundleError::Binding(
                "listing source artifact"
            )
        )
    ));
    Ok(())
}
