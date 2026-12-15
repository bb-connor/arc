use super::*;

#[test]
fn finding_challenge_finalization_refuses_bond_impairment_at_settlement() -> TestResult {
    let case = finalizing_liability()?;

    // Every check the coordinator owns passes: the head, the seller, the
    // retained authorization, the enforcement signature, the observer, and
    // the anchor publisher. Settlement then refuses the impairment itself,
    // because no authenticated allocation hold or qualified vault read can
    // back it.
    let refused = case
        .finalize_observing(&UnreachablePublisher, SETTLEMENT_NOW)?
        .expect_err("settlement refuses every bond impairment");
    let ChallengeCoordinatorError::Settlement(detail) = &refused else {
        return Err(format!("unexpected refusal: {refused:?}").into());
    };
    let hold_unavailable =
        chio_settle::SettlementError::FindingAllocationHoldUnavailable.to_string();
    let unsupported = chio_settle::SettlementError::Unsupported(
        "bond impairment requires an authenticated operator offer and qualified vault read"
            .to_owned(),
    )
    .to_string();
    assert!(
        *detail == hold_unavailable || *detail == unsupported,
        "unexpected settlement refusal: {detail}"
    );
    assert_eq!(
        case.intent_state()?,
        FindingEffectIntentState::Pending,
        "nothing was dispatched, so the impairment never left its fence"
    );
    assert!(case
        .deployment
        .challenges
        .get_effect_root_binding(&enforcement_root_intent_key())?
        .is_none());
    let parked = case.head()?;
    assert_eq!(parked.state, FindingLiabilityState::Finalizing);
    assert!(parked.publication_pending);
    assert!(case.deployment.purchases.sales_blocked(LISTING_ID)?);
    Ok(())
}
#[test]
fn finding_challenge_an_observer_cannot_weaken_deployment_finality() -> TestResult {
    let case = finalizing_liability()?;

    // The trusted observer signs a self-consistent snapshot at one
    // confirmation, then the finalization authority binds that exact
    // snapshot. The deployment still requires 64 confirmations, so neither
    // signature may weaken the operator-pinned chain policy.
    let mut snapshot_body = case.snapshot.body.clone();
    snapshot_body.finality_policy = "confirmations>=1".to_string();
    snapshot_body.observed_finality = FindingObservedFinality::Confirmations { depth: 1 };
    snapshot_body.snapshot_id = String::new();
    snapshot_body.snapshot_id = compute_snapshot_id(&snapshot_body)?;
    let snapshot = SignedExportEnvelope::sign(
        snapshot_body,
        &schema_signer(34, FindingFinalizedBondSnapshot::SCHEMA_ID)?,
    )?;

    let refused = case
        .coordinator
        .refresh_finalizing_enforcement(
            &case.authorized()?,
            &snapshot,
            &case.seller,
            SETTLEMENT_NOW,
        )
        .expect_err("the observer cannot choose a shallower finality policy");
    assert!(
        matches!(
            &refused,
            ChallengeCoordinatorError::Settlement(detail)
                if detail.contains("does not match the pinned finality requirement")
        ),
        "{refused:?}"
    );
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);
    assert_eq!(case.head()?.state, FindingLiabilityState::Finalizing);
    Ok(())
}
#[test]
fn finding_challenge_snapshot_seller_must_match_the_durable_liability() -> TestResult {
    let case = finalizing_liability()?;
    let substituted_seller = public_key(74);
    let mut snapshot_body = case.snapshot.body.clone();
    snapshot_body.seller = substituted_seller.id();
    snapshot_body.snapshot_id = String::new();
    snapshot_body.snapshot_id = compute_snapshot_id(&snapshot_body)?;
    let snapshot = SignedExportEnvelope::sign(
        snapshot_body,
        &schema_signer(34, FindingFinalizedBondSnapshot::SCHEMA_ID)?,
    )?;

    let mut enforcement_body = case.enforcement.body.clone();
    enforcement_body.bond_snapshot_ref = snapshot.body_ref()?;
    enforcement_body.enforcement_id = String::new();
    enforcement_body.enforcement_id = compute_enforcement_id(&enforcement_body)?;
    let enforcement = SignedExportEnvelope::sign(
        enforcement_body,
        &schema_signer(32, FindingChallengeEnforcement::SCHEMA_ID)?,
    )?;

    let refused = case
        .coordinator
        .finalize(
            &case.liability_key,
            &enforcement,
            &case.penalty,
            &snapshot,
            &substituted_seller,
            &settlement_config()?,
            &settlement_config()?.operator_address,
            &evm_vault_snapshot(),
            &enforcement_anchor_proof(&enforcement)?,
            &QualifiedObservations,
            &UnreachablePublisher,
            fixture_commit_time(SETTLEMENT_NOW),
        )
        .expect_err("an observer cannot substitute the liability's admitted seller");
    assert!(matches!(
        refused,
        ChallengeCoordinatorError::LiabilityIdentity("seller")
    ));
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);
    Ok(())
}
#[test]
fn finding_challenge_finalization_requires_the_retained_enforcement_envelope() -> TestResult {
    let case = finalizing_liability()?;
    let mut body = case.enforcement.body.clone();
    let [buyer, community] = body.destinations.as_mut_slice() else {
        return Err("the retained enforcement carries two payout destinations".into());
    };
    buyer.amount.units += 1;
    community.amount.units -= 1;
    body.enforcement_id.clear();
    body.enforcement_id = compute_enforcement_id(&body)?;
    let substituted = SignedExportEnvelope::sign(
        body,
        &schema_signer(32, FindingChallengeEnforcement::SCHEMA_ID)?,
    )?;

    let refused = case
        .coordinator
        .finalize(
            &case.liability_key,
            &substituted,
            &case.penalty,
            &case.snapshot,
            &case.seller,
            &settlement_config()?,
            &settlement_config()?.operator_address,
            &evm_vault_snapshot(),
            &enforcement_anchor_proof(&substituted)?,
            &QualifiedObservations,
            &UnreachablePublisher,
            fixture_commit_time(SETTLEMENT_NOW),
        )
        .expect_err("a newly signed payout envelope cannot replace retained authorization");
    let ChallengeCoordinatorError::Settlement(detail) = refused else {
        return Err(format!("unexpected substituted-enforcement rejection: {refused:?}").into());
    };
    assert!(
        detail.contains("retained finalizing authorization")
            || detail.contains("retained enforcement semantics")
            || detail.contains("snapshot refresh is outside the retained authorization"),
        "unexpected substituted-enforcement settlement rejection: {detail}"
    );
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);
    Ok(())
}
#[test]
fn finding_challenge_an_enforcement_naming_another_vault_never_reaches_the_publisher() -> TestResult
{
    let case = finalizing_liability()?;
    // An instruction, an observation, and a live contract read that all
    // agree with each other about a vault this liability was never opened
    // against. Every check downstream of the head is satisfied.
    let elsewhere = chain_hash(0x45);
    let (enforcement, snapshot) = enforcement_pair_at_vault(
        &case.liability_key,
        &case.enforcement.body.finding_id,
        &case.seller,
        &case.intent_key,
        &case.enforcement.body.penalty_ref,
        &elsewhere,
    )?;

    let refused = case
        .coordinator
        .finalize(
            &case.liability_key,
            &enforcement,
            &case.penalty,
            &snapshot,
            &case.seller,
            &settlement_config()?,
            &settlement_config()?.operator_address,
            &evm_vault_snapshot_for(&elsewhere),
            &enforcement_anchor_proof(&enforcement)?,
            &QualifiedObservations,
            &UnreachablePublisher,
            fixture_commit_time(SETTLEMENT_NOW),
        )
        .expect_err("one liability may only impair the vault it was opened against");
    assert!(matches!(
        refused,
        ChallengeCoordinatorError::LiabilityIdentity("vault_id")
    ));
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);
    assert_eq!(case.head()?.state, FindingLiabilityState::Finalizing);
    Ok(())
}
#[test]
fn finding_challenge_a_snapshot_from_an_expired_observer_key_authorizes_nothing() -> TestResult {
    let case = finalizing_liability()?;
    let mut config = market_config();
    config.settlement_observer.valid_until = case.snapshot.body.observed_at.saturating_add(1);
    let coordinator = case
        .deployment
        .coordinator_under(&config, FindingDisputeLockDisposition::Forfeited)?;

    let refused = coordinator
        .finalize(
            &case.liability_key,
            &case.enforcement,
            &case.penalty,
            &case.snapshot,
            &case.seller,
            &settlement_config()?,
            &settlement_config()?.operator_address,
            &evm_vault_snapshot(),
            &enforcement_anchor_proof(&case.enforcement)?,
            &QualifiedObservations,
            &UnreachablePublisher,
            fixture_commit_time(SETTLEMENT_NOW),
        )
        .expect_err("an expired observer key cannot authorize impairment");
    assert!(matches!(
        refused,
        ChallengeCoordinatorError::SettlementObserverLifecycle(_)
    ));
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);

    let config = market_config();
    let revoked = case.deployment.coordinator_under_with_status(
        &config,
        Arc::new(TestAuthorityStatusResolver {
            revoked_authority: Some(config.settlement_observer.authority_id.clone()),
            revoked_from_override: Some(case.snapshot.body.observed_at.saturating_add(1)),
            ..TestAuthorityStatusResolver::live()
        }),
        FindingDisputeLockDisposition::Forfeited,
    )?;
    let refused = revoked.finalize(
        &case.liability_key,
        &case.enforcement,
        &case.penalty,
        &case.snapshot,
        &case.seller,
        &settlement_config()?,
        &settlement_config()?.operator_address,
        &evm_vault_snapshot(),
        &anchor_proof()?,
        &QualifiedObservations,
        &UnreachablePublisher,
        fixture_commit_time(SETTLEMENT_NOW),
    );
    assert!(matches!(
        refused,
        Err(ChallengeCoordinatorError::SettlementObserverLifecycle(_))
    ));
    assert_eq!(case.intent_state()?, FindingEffectIntentState::Pending);
    Ok(())
}
#[test]
fn finding_challenge_rotated_snapshot_cannot_replace_a_bound_enforcement_root() -> TestResult {
    let case = finalizing_liability()?;
    case.bind_enforcement_root()?;
    let authorized = case.authorized()?;
    // A later observation of the same vault, signed by the same observer.
    let mut body = case.snapshot.body.clone();
    body.observed_at = OBSERVED_AT + 1;
    body.snapshot_id = String::new();
    body.snapshot_id = compute_snapshot_id(&body)?;
    let independently_rotated = SignedExportEnvelope::sign(
        body,
        &schema_signer(34, FindingFinalizedBondSnapshot::SCHEMA_ID)?,
    )?;

    let refused = case
        .coordinator
        .refresh_finalizing_enforcement(
            &authorized,
            &independently_rotated,
            &case.seller,
            SETTLEMENT_NOW + 1,
        )
        .expect_err("a rotated snapshot cannot rewrite a bound enforcement root");
    assert!(matches!(
        refused,
        ChallengeCoordinatorError::Settlement(detail)
            if detail.contains("only before anchor binding or dispatch")
    ));
    Ok(())
}
#[test]
#[ignore = "finding collateral snapshot verification held (chio-settle verify_finding_collateral_snapshot)"]
fn finding_challenge_digest_mismatch_reaches_an_enforced_sanction() -> TestResult {
    run_finding_challenge_digest_mismatch()
}
#[test]
#[ignore = "finding collateral snapshot verification held (chio-settle verify_finding_collateral_snapshot)"]
fn finding_challenge_evidence_invalid_reaches_an_enforced_sanction() -> TestResult {
    let deployment = deployment()?;
    let coordinator = deployment.coordinator(FindingDisputeLockDisposition::Forfeited)?;
    let governance = governance()?;
    let challenged = challenged_finding()?;
    let challenger_sale = settle_purchase(&deployment, "alpha", BUYER_ONE_DESTINATION, 50, NOW)?;
    let other_sale = settle_purchase(&deployment, "beta", BUYER_TWO_DESTINATION, 50, NOW + 1)?;

    // The finding's own production evidence carries a signature that
    // belongs to another body, which is affirmative invalidity.
    let case = evidence_invalid_case(
        &challenged,
        ProductionShape::ForeignSignature,
        &challenger_sale,
        Filing::Buyer,
    )?;
    let challenge_id = case.challenge.body.challenge_id.clone();
    coordinator.submit(&case.challenge, &challenged.raw_finding, NOW + 2)?;
    assert_eq!(
        coordinator.admit_evaluation(&challenge_id, NOW + 3)?,
        EvaluationAdmission::Admitted
    );

    let stake = usd(300);
    let required = usd(5_000);
    let collateral = collateral_facts(&stake, &required, &deployment.allocation_id, 5_000);
    let evidence = case.evidence();
    let evaluated = coordinator
        .evaluate(&evaluation_request(
            &case.challenge,
            &challenged,
            &evidence,
            &collateral,
            NOW + 4,
        ))?
        .ok_or("a receipt that does not verify is adjudicated")?;
    assert_eq!(evaluated.state, FindingChallengeState::Upheld);
    assert_eq!(evaluated.outcome.body.reason, "evidence_signature_invalid");
    let FindingChallengeFacet::EvidenceInvalid(facet) = &evaluated.outcome.body.facet else {
        return Err("an evidence-invalid challenge carries an evidence-invalid facet".into());
    };
    assert_eq!(
        facet.invalidity,
        FindingEvidenceInvalidity::SignatureInvalid
    );

    let identity = liability_identity(&challenged.finding.finding_id, &deployment.allocation_id);
    let upheld = uphold_across_claim_window(
        &coordinator,
        &market_terms(CLAIM_WINDOW_SECS)?,
        &case.challenge,
        &evaluated.outcome,
        &identity,
        2,
        &[
            challenger_sale.purchase_key.clone(),
            other_sale.purchase_key.clone(),
        ],
        &collateral,
        &governance.context(),
        &governance.sanction_case,
        NOW + 5,
    )?;
    assert!(deployment.purchases.sales_blocked(LISTING_ID)?);
    assert_eq!(
        deployment
            .challenges
            .get_liability(&upheld.liability_key)?
            .ok_or("liability head is durable")?
            .purchase_cutoff_slot,
        Some(2)
    );

    // Two retained sales keep 100 units of exposure encumbered each, so the
    // checked candidate is the 300-unit base stake plus 200 units of open
    // encumbrance, inside the 5000-unit signed requirement.
    let sealed = &upheld.sealed;
    assert_eq!(sealed.total_realized_spend_units, 100);
    assert_eq!(sealed.distribution.slash, usd(500));
    assert_eq!(sealed.distribution.buyer_pool_units, 100);
    assert_eq!(sealed.distribution.community_fund_units, 400);
    let allocation = allocation_by_destination(&sealed.distribution);
    assert_eq!(
        allocation,
        std::collections::BTreeMap::from([
            (buyer_destination(41), 50),
            (buyer_destination(42), 50),
            (COMMUNITY_FUND_DESTINATION.to_string(), 400),
        ]),
        "each harmed buyer takes exactly its pro rata share and the remainder goes to the fund"
    );
    let summed: u64 = allocation.values().sum();
    assert_eq!(summed, sealed.distribution.slash.units);
    // The challenger filed this dispute and was also harmed by it. It is
    // paid as a buyer and nothing more: no bounty destination and no
    // challenge-administration pool appears in the distribution.
    assert!(!allocation.contains_key(CHALLENGER_BOUNTY_DESTINATION));
    assert!(!allocation.contains_key(CHALLENGE_POOL_DESTINATION));

    let authorized = impair_after_appeal(
        &coordinator,
        &governance,
        &upheld,
        &evaluated.outcome,
        &identity,
        APPEAL_FINAL_AT,
    )?;
    assert_eq!(authorized.enforcement.body.amount, usd(500));
    assert_eq!(authorized.slash.penalty.body.penalty_amount, usd(500));
    assert_eq!(
        authorized.slash.evaluation.effective_state,
        OpenMarketPenaltyEffectiveState::BondSlashed
    );
    for destination in &authorized.enforcement.body.destinations {
        assert_ne!(destination.destination, CHALLENGER_BOUNTY_DESTINATION);
        assert_ne!(destination.destination, CHALLENGE_POOL_DESTINATION);
    }
    Ok(())
}
#[test]
#[ignore = "finding collateral snapshot verification held (chio-settle verify_finding_collateral_snapshot)"]
fn finding_challenge_replay_contradiction_reaches_an_enforced_sanction() -> TestResult {
    let deployment = deployment()?;
    let coordinator = deployment.coordinator(FindingDisputeLockDisposition::Forfeited)?;
    let governance = governance()?;
    let challenged = challenged_finding()?;
    let sale = settle_purchase(&deployment, "alpha", BUYER_ONE_DESTINATION, 60, NOW)?;

    // The seller claimed the predicate holds; the reproduction shows the
    // candidate phase failing too.
    let case = replay_case(
        &challenged,
        "replay",
        &[PhaseShape::baseline_fails(), PhaseShape::candidate_fails()],
        None,
        &sale,
    )?;
    let challenge_id = case.challenge.body.challenge_id.clone();
    coordinator.submit(&case.challenge, &challenged.raw_finding, NOW + 1)?;
    assert_eq!(
        coordinator.admit_evaluation(&challenge_id, NOW + 2)?,
        EvaluationAdmission::Admitted
    );

    let stake = usd(300);
    let required = usd(5_000);
    let collateral = collateral_facts(&stake, &required, &deployment.allocation_id, 5_000);
    let reproductions = case.reproductions();
    let evidence = case.evidence(&reproductions);
    let evaluated = coordinator
        .evaluate(&evaluation_request(
            &case.challenge,
            &challenged,
            &evidence,
            &collateral,
            NOW + 3,
        ))?
        .ok_or("a completed contradicting reproduction is adjudicated")?;
    assert_eq!(evaluated.state, FindingChallengeState::Upheld);
    assert_eq!(
        evaluated.outcome.body.reason,
        "replay_contradiction_confirmed"
    );
    let FindingChallengeFacet::ReplayContradiction(facet) = &evaluated.outcome.body.facet else {
        return Err("a replay challenge carries a replay facet".into());
    };
    assert_eq!(
        facet.predicate_result,
        FindingReplayPredicateResult::ConfirmedContradiction
    );
    assert_eq!(facet.recipe_sha256, challenged.recipe_sha256);

    let identity = liability_identity(&challenged.finding.finding_id, &deployment.allocation_id);
    let upheld = uphold_across_claim_window(
        &coordinator,
        &market_terms(CLAIM_WINDOW_SECS)?,
        &case.challenge,
        &evaluated.outcome,
        &identity,
        1,
        std::slice::from_ref(&sale.purchase_key),
        &collateral,
        &governance.context(),
        &governance.sanction_case,
        NOW + 4,
    )?;
    assert!(deployment.purchases.sales_blocked(LISTING_ID)?);
    assert_eq!(upheld.sealed.total_realized_spend_units, 60);
    // One retained sale keeps 100 units encumbered against the allocation.
    assert_eq!(upheld.sealed.distribution.slash, usd(400));
    assert_eq!(upheld.sealed.distribution.buyer_pool_units, 60);
    assert_eq!(
        allocation_by_destination(&upheld.sealed.distribution),
        std::collections::BTreeMap::from([
            (buyer_destination(41), 60),
            (COMMUNITY_FUND_DESTINATION.to_string(), 340),
        ])
    );

    let authorized = impair_after_appeal(
        &coordinator,
        &governance,
        &upheld,
        &evaluated.outcome,
        &identity,
        APPEAL_FINAL_AT,
    )?;
    assert_eq!(authorized.enforcement.body.amount, usd(400));
    assert_eq!(authorized.slash.penalty.body.penalty_amount, usd(400));
    assert_eq!(
        authorized.slash.evaluation.effective_state,
        OpenMarketPenaltyEffectiveState::BondSlashed
    );
    Ok(())
}
#[test]
fn finding_market_configuration_validates_listing_and_snapshot_pins() -> TestResult {
    let mut duplicate_listing = market_config();
    duplicate_listing
        .listing
        .public_key
        .clone_from(&duplicate_listing.venue.public_key);
    assert!(duplicate_listing.validate().is_err());

    let mut circular_status_authority = market_config();
    circular_status_authority
        .authority_status
        .public_key
        .clone_from(&circular_status_authority.governance_root.public_key);
    assert!(circular_status_authority.validate().is_err());

    let mut unbounded_snapshot = market_config();
    unbounded_snapshot.max_snapshot_age_secs = 0;
    assert!(unbounded_snapshot.validate().is_err());

    let mut non_i_json_evaluator = market_config();
    non_i_json_evaluator.challenge_evaluator.key_epoch = I_JSON_MAX_SAFE_INTEGER + 1;
    assert!(non_i_json_evaluator.validate().is_err());
    Ok(())
}
