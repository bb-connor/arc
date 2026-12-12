use super::*;

pub(super) fn verify_seller_authorization_lifecycle(
    authorization: &SignedFindingSellerAuthorization,
    authority_status: &SignedFindingAuthorityStatus,
    config: &FindingMarketConfig,
    now: u64,
) -> Result<(), String> {
    let status_key = config
        .authority_status
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_authority_status(authority_status, &status_key)
        .map_err(|error| error.to_string())?;
    let status = &authority_status.body;
    if !config.authority_status.covers(status.observed_at) || !config.authority_status.covers(now) {
        return Err("authority-status signer is not live at activation".into());
    }
    let authorization = &authorization.body;
    if status.status_ref != authorization.revocation_status_ref
        || status.authority_id != authorization.authorization_id
        || status.key != authorization.issuer
        || status.key_epoch != FINDING_SELLER_AUTHORIZATION_KEY_EPOCH_V1
    {
        return Err("seller authorization status does not bind the exact authorization".into());
    }
    if status.observed_at < authorization.issued_at {
        return Err("seller authorization status predates the authorization".into());
    }
    if status.observed_at > now
        || now.saturating_sub(status.observed_at) > FINDING_AUTHORITY_STATUS_MAX_AGE_SECS
    {
        return Err("seller authorization status is not a fresh current reading".into());
    }
    if status.revoked_from.is_some() {
        return Err("seller authorization is revoked at activation".into());
    }
    Ok(())
}

pub(super) fn verify_listing_authority_lifecycle(
    listing: &SignedGenericListing,
    pricing_hint: &chio_open_market::listing::SignedListingPricingHint,
    authority_status: &SignedFindingAuthorityStatus,
    config: &FindingMarketConfig,
    now: u64,
) -> Result<(), String> {
    let listing_key = config.listing.key().map_err(|error| error.to_string())?;
    let status_key = config
        .authority_status
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_authority_status(authority_status, &status_key)
        .map_err(|error| error.to_string())?;
    let status = &authority_status.body;
    if !config.authority_status.covers(status.observed_at) || !config.authority_status.covers(now) {
        return Err("authority-status signer is not live at activation".into());
    }
    if status.status_ref != config.listing.revocation_status_ref
        || status.authority_id != config.listing.authority_id
        || status.key != listing_key
        || status.key_epoch != config.listing.key_epoch
    {
        return Err("listing authority status does not bind the deployment pin".into());
    }
    if status.observed_at < listing.body.published_at
        || status.observed_at < pricing_hint.body.issued_at
    {
        return Err("listing authority status predates the listing or pricing hint".into());
    }
    if status.observed_at > now
        || now.saturating_sub(status.observed_at) > FINDING_AUTHORITY_STATUS_MAX_AGE_SECS
    {
        return Err("listing authority status is not a fresh current reading".into());
    }
    if status.revoked_from.is_some() {
        return Err("listing authority is revoked at activation".into());
    }
    Ok(())
}

pub(in crate::trust_control) fn verify_status_operator_authority_lifecycle(
    authority_status: &SignedFindingAuthorityStatus,
    config: &FindingMarketConfig,
    feed_id: &str,
    status_epoch_generated_at: u64,
    now: u64,
    boundary: &str,
) -> Result<(), String> {
    let operator_key = config
        .status_feed_operator
        .require_live(feed_id, now)
        .map_err(|error| error.to_string())?;
    let status_key = config
        .authority_status
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_authority_status(authority_status, &status_key)
        .map_err(|error| error.to_string())?;
    let operator = &config.status_feed_operator.authority;
    let status = &authority_status.body;
    if !config.authority_status.covers(status.observed_at) || !config.authority_status.covers(now) {
        return Err(format!("authority-status signer is not live at {boundary}"));
    }
    if !operator.covers(status.observed_at) {
        return Err("status operator reading is outside its configured authority window".into());
    }
    if status.status_ref != operator.revocation_status_ref
        || status.authority_id != operator.authority_id
        || status.key != operator_key
        || status.key_epoch != operator.key_epoch
    {
        return Err("status operator reading does not bind the configured authority".into());
    }
    if status.observed_at < status_epoch_generated_at {
        return Err(format!(
            "status operator reading predates the retained status epoch at {boundary}"
        ));
    }
    if status.observed_at > now
        || now.saturating_sub(status.observed_at) > FINDING_AUTHORITY_STATUS_MAX_AGE_SECS
    {
        return Err(format!(
            "status operator reading is not fresh at {boundary}"
        ));
    }
    if status
        .revoked_from
        .is_some_and(|revoked_from| revoked_from <= now)
    {
        return Err(format!("status operator is revoked at {boundary}"));
    }
    Ok(())
}

pub(crate) fn verify_venue_authority_lifecycle(
    admission: &SignedFindingAdmission,
    authority_status: &SignedFindingAuthorityStatus,
    config: &FindingMarketConfig,
    now: u64,
) -> Result<(), String> {
    let venue_key = config.venue.key().map_err(|error| error.to_string())?;
    let status_key = config
        .authority_status
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_authority_status(authority_status, &status_key)
        .map_err(|error| error.to_string())?;
    let status = &authority_status.body;
    if !config.authority_status.covers(status.observed_at) || !config.authority_status.covers(now) {
        return Err("authority-status signer is not live at activation".into());
    }
    if !config.venue.covers(now) {
        return Err("venue authority is not live at activation".into());
    }
    if status.status_ref != config.venue.revocation_status_ref
        || status.authority_id != config.venue.authority_id
        || status.key != venue_key
        || status.key_epoch != config.venue.key_epoch
    {
        return Err("venue authority status does not bind the deployment pin".into());
    }
    if status.observed_at < admission.body.issued_at {
        return Err("venue authority status predates the admission".into());
    }
    if status.observed_at > now
        || now.saturating_sub(status.observed_at) > FINDING_AUTHORITY_STATUS_MAX_AGE_SECS
    {
        return Err("venue authority status is not a fresh current reading".into());
    }
    if status.revoked_from.is_some() {
        return Err("venue authority is revoked at activation".into());
    }
    Ok(())
}

pub(crate) fn verify_profile_for_activation(
    profile: &SignedFindingChallengeVerifierProfile,
    expected_envelope_sha256: &str,
    governance_authority_status: &SignedFindingAuthorityStatus,
    config: &FindingMarketConfig,
    now: u64,
) -> Result<(), String> {
    profile.body.validate().map_err(|error| error.to_string())?;
    chio_finding_verifier::validate_supported_finding_verifier_profile(&profile.body)
        .map_err(|error| error.to_string())?;
    let digest = canonical_digest_of(profile)?;
    if digest != expected_envelope_sha256 {
        return Err("retained profile digest does not match the admission".to_string());
    }
    let governance_key = config
        .governance_root
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_profile(profile, &governance_key).map_err(|error| error.to_string())?;
    if !config.governance_root.covers(profile.body.issued_at) {
        return Err("profile was issued outside the governance key validity window".to_string());
    }
    if now < profile.body.issued_at || now >= profile.body.expires_at {
        return Err("verifier profile is not live at activation".to_string());
    }
    verify_profile_governance_lifecycle(
        profile,
        governance_authority_status,
        config,
        now,
        "activation",
    )
}

fn verify_authority_policy_matches_deployment(
    label: &str,
    policy: &FindingAuthorityKeyPolicy,
    pin: &FindingAuthorityPin,
) -> Result<(), String> {
    let key = pin.key().map_err(|error| error.to_string())?;
    if policy.authority_id != pin.authority_id
        || policy.key != key
        || policy.key_epoch != pin.key_epoch
        || policy.valid_from != pin.valid_from
        || policy.valid_until != pin.valid_until
        || policy.revocation_status_ref != pin.revocation_status_ref
    {
        return Err(format!(
            "profile {label} authority does not match the deployment pin"
        ));
    }
    Ok(())
}

pub(crate) fn verify_profile_settlement_authorities(
    profile: &SignedFindingChallengeVerifierProfile,
    admission: &SignedFindingAdmission,
    config: &FindingMarketConfig,
) -> Result<(), String> {
    for (label, profile_policy, admission_policy, deployment_pin) in [
        (
            "purchase",
            &profile.body.purchase_authority,
            &admission.body.purchase_authority,
            &config.purchase,
        ),
        (
            "failed-delivery",
            &profile.body.failed_delivery_authority,
            &admission.body.failed_delivery_authority,
            &config.failed_delivery,
        ),
    ] {
        if profile_policy != admission_policy {
            return Err(format!(
                "profile {label} authority does not match the admission policy"
            ));
        }
        verify_authority_policy_matches_deployment(label, profile_policy, deployment_pin)?;
    }
    Ok(())
}

pub(crate) fn verify_report_authority_lifecycle(
    report: &SignedFindingVerifierReport,
    authority_status: &SignedFindingAuthorityStatus,
    profile: &SignedFindingChallengeVerifierProfile,
    finding: &Finding,
    config: &FindingMarketConfig,
    now: u64,
) -> Result<(), String> {
    let instant = report.body.evaluation_time;
    let verifier_key = config
        .verifier_report
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_verifier_report(report, &verifier_key).map_err(|error| error.to_string())?;
    if !config.verifier_report.covers(instant) {
        return Err("verifier report evaluation is outside the pinned key validity window".into());
    }
    if !config.verifier_report.covers(now) {
        return Err("verifier report authority is not live at activation".into());
    }
    if instant < profile.body.issued_at || instant >= profile.body.expires_at {
        return Err("verifier report evaluation is outside the profile lifecycle".into());
    }
    if instant < finding.issued_at || instant >= finding.expires_at {
        return Err("verifier report evaluation is outside the Finding lifecycle".into());
    }
    if report.body.verifier_key_epoch != config.verifier_report.key_epoch {
        return Err("verifier report key epoch does not match the deployment pin".into());
    }
    let policy = &profile.body.verifier_report_signer;
    if policy.authority_id != config.verifier_report.authority_id
        || policy.key != verifier_key
        || policy.key_epoch != config.verifier_report.key_epoch
        || policy.revocation_status_ref != config.verifier_report.revocation_status_ref
    {
        return Err("profile verifier-report authority does not match the deployment pin".into());
    }
    if instant < policy.valid_from || instant >= policy.valid_until {
        return Err("verifier report evaluation is outside the profile signer policy".into());
    }
    if now < policy.valid_from || now >= policy.valid_until {
        return Err("profile verifier-report authority is not live at activation".into());
    }

    let status_key = config
        .authority_status
        .key()
        .map_err(|error| error.to_string())?;
    verify_signed_authority_status(authority_status, &status_key)
        .map_err(|error| error.to_string())?;
    let status = &authority_status.body;
    if !config.authority_status.covers(status.observed_at) || !config.authority_status.covers(now) {
        return Err("authority-status signer is not live at activation".into());
    }
    if status.status_ref != config.verifier_report.revocation_status_ref
        || status.authority_id != config.verifier_report.authority_id
        || status.key != verifier_key
        || status.key_epoch != config.verifier_report.key_epoch
    {
        return Err("verifier authority status does not bind the deployment pin".into());
    }
    if status.observed_at < instant {
        return Err("verifier authority status predates the report evaluation".into());
    }
    if status.observed_at > now
        || now.saturating_sub(status.observed_at) > FINDING_AUTHORITY_STATUS_MAX_AGE_SECS
    {
        return Err("verifier authority status is not a fresh current reading".into());
    }
    if status.revoked_from.is_some() {
        return Err("verifier report authority is revoked at activation".into());
    }
    Ok(())
}
