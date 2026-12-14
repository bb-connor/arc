use super::*;

#[test]
fn finding_challenge_governance_charter_must_be_issued_inside_the_pinned_window() -> TestResult {
    let mut deployment = deployment()?;
    let governance = governance()?;
    let mut historical_policy = market_config().governance_authority;
    historical_policy.valid_from = NOW - 650;
    Arc::make_mut(&mut deployment.filings)
        .case_governance_policies
        .get_mut()
        .map_err(|_| "governance-policy index lock is poisoned")?
        .insert(
            signed_envelope_sha256(&governance.charter)?,
            historical_policy,
        );
    let live = deployment.coordinator(FindingDisputeLockDisposition::Forfeited)?;
    let ready = ready_to_uphold(&deployment, &live)?;
    let coordinator = deployment.coordinator(FindingDisputeLockDisposition::Forfeited)?;
    let stake = usd(300);
    let required = usd(5_000);

    let refused = coordinator
        .uphold(
            &ready.challenge_id,
            &ready.challenge,
            &ready.outcome,
            &liability_identity(&ready.finding.finding_id, &deployment.allocation_id),
            &market_terms(CLAIM_WINDOW_SECS)?,
            0,
            &[],
            &collateral_facts(&stake, &required, &deployment.allocation_id, 5_000),
            &governance.context(),
            &governance.sanction_case,
            NOW + 2,
        )
        .expect_err("a same-key charter predating the configured lifecycle opens no liability");
    assert!(matches!(
        refused,
        ChallengeCoordinatorError::AuthorityLifecycle {
            role: "historical governance charter",
            ..
        }
    ));
    assert_eq!(liability_heads(&deployment, &ready.finding.finding_id)?, 0);
    assert!(deployment.purchases.sales_blocked(LISTING_ID)?);
    Ok(())
}

/// f2 3.11 (D4, D5): a governance case is a `GovernanceAuthority` record.
/// The capability role cannot sign one, a capability key used under the
/// governance role is not enrolled, and the governance root, a `Subject`
/// key after the split, no longer verifies one.
#[test]
fn governance_case_signed_by_the_capability_key_is_refused() -> TestResult {
    use chio_core::crypto::{AuthorityRole, RoleSigner};
    let config = market_config();
    let case = governance()?.sanction_case;
    case.clone().verify(&config)?;

    let capability = keypair(70);
    assert!(SignedGenericGovernanceCase::sign(
        case.body.clone(),
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(capability.clone())),
    )
    .is_err());
    let forged = SignedGenericGovernanceCase::sign(
        case.body.clone(),
        &RoleSigner::new(AuthorityRole::GovernanceAuthority, Arc::new(capability)),
    )?;
    assert!(forged.verify(&config).is_err());

    let by_root = SignedGenericGovernanceCase::sign(
        case.body,
        &RoleSigner::new(
            AuthorityRole::GovernanceAuthority,
            Arc::new(governance_root_keypair()),
        ),
    )?;
    assert!(by_root.verify(&config).is_err());
    Ok(())
}

/// f2 3.13 (D5): a market penalty is a `GovernanceAuthority` record signed
/// by the market penalty pin. The capability role cannot sign one, and
/// neither an unenrolled key nor a `Subject` authority verifies one.
#[test]
fn penalty_signed_by_the_capability_key_is_refused() -> TestResult {
    use chio_core::crypto::{AuthorityRole, RoleSigner};
    let config = market_config();
    let penalty = fixture_slash_penalty()?;
    penalty.clone().verify(&config)?;

    let capability = keypair(70);
    assert!(SignedOpenMarketPenalty::sign(
        penalty.body.clone(),
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(capability.clone())),
    )
    .is_err());
    let forged = SignedOpenMarketPenalty::sign(
        penalty.body.clone(),
        &RoleSigner::new(AuthorityRole::GovernanceAuthority, Arc::new(capability)),
    )?;
    assert!(forged.verify(&config).is_err());

    let by_evaluator = SignedOpenMarketPenalty::sign(
        penalty.body,
        &RoleSigner::new(AuthorityRole::GovernanceAuthority, Arc::new(keypair(31))),
    )?;
    assert!(by_evaluator.verify(&config).is_err());
    Ok(())
}
