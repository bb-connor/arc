/// One liability head driven to `finalizing` with its seller-impairment
/// intent fenced, paired with the enforcement the settlement choke point
/// verifies. The head carries exactly the allocation and vault the
/// enforcement names, as the appeal path leaves it.
struct FinalizingLiability {
    deployment: Deployment,
    coordinator: FindingChallengeCoordinator,
    liability_key: String,
    seller: PublicKey,
    intent_key: String,
    retraction_key: String,
    enforcement: SignedFindingChallengeEnforcement,
    penalty: SignedOpenMarketPenalty,
    slash: FindingPenaltyOutcome,
    snapshot: SignedFindingFinalizedBondSnapshot,
}

fn finalizing_liability() -> Result<FinalizingLiability, AnyError> {
    let deployment = deployment()?;
    let coordinator = deployment.coordinator(FindingDisputeLockDisposition::Forfeited)?;
    let (finding, raw) = finding_artifact()?;
    let challenge = buyer_challenge(41)?;
    coordinator.submit(&challenge, &raw, NOW)?;
    deployment
        .challenges
        .begin_evaluation(&challenge.body.challenge_id, NOW + 1)?;
    let allocation_id = byte_hex64(0xa1);
    let outcome = upheld_outcome(&challenge, &allocation_id, 0, "USD")?;
    let outcome_json = canonical_json_bytes(&outcome)?;
    let outcome_ref = outcome.body_ref()?;
    deployment
        .filings
        .retain_evaluator_policy(&outcome_ref, &market_config().challenge_evaluator)?;
    deployment
        .challenges
        .record_test_upheld_verdict_with_exposure_fence(
            &challenge.body.challenge_id,
            &outcome_ref.to_hex(),
            &outcome_json,
            &allocation_id,
            0,
            NOW + 1,
        )?;

    let liability_key = byte_hex64(0xb1);
    let seller = public_key(73);
    let seller_hex = seller.id().to_hex();
    deployment
        .challenges
        .open_liability(&chio_store_sqlite::FindingLiabilityInput {
            liability_key: &liability_key,
            defect_key: &derive_defect_key(&finding.finding_id),
            finding_id: &finding.finding_id,
            listing_id: LISTING_ID,
            allocation_id: &allocation_id,
            seller_hex: &seller_hex,
            venue_id: VENUE_ID,
            chain_id: &settlement_config()?.chain_id,
            vault_contract: BOND_VAULT_CONTRACT,
            vault_id: &chain_hash(0x44),
            opened_at: NOW,
        })?;
    deployment.challenges.uphold_liability(
        &liability_key,
        &challenge.body.challenge_id,
        1,
        NOW + 2 + CLAIM_WINDOW_SECS,
        NOW + 2,
    )?;
    deployment.purchases.register_community_fund_destination(
        &allocation_id,
        EVM_COMMUNITY_FUND,
        NOW + 2,
    )?;
    deployment.purchases.admit_payout_destination(
        &allocation_id,
        EVM_BUYER_DESTINATION,
        NOW + 2,
    )?;
    // The sanction the impairment settles under. Dispatch requires it to
    // still be the live case head, exactly as the coordinator records it
    // when it upholds a liability.
    deployment.challenges.record_governance_case(
        &chio_store_sqlite::FindingGovernanceCaseInput {
            case_id: FIXTURE_SANCTION_CASE_ID,
            finding_id: &finding.finding_id,
            listing_id: LISTING_ID,
            liability_key: &liability_key,
            case_kind: chio_store_sqlite::FindingGovernanceCaseKind::Sanction,
            case_state: "enforced",
            appeal_of_case_id: None,
            supersedes_case_id: None,
            recorded_at: NOW + 2,
        },
    )?;
    deployment.challenges.begin_appeal_window(
        &liability_key,
        FindingLiabilityState::UpheldPendingClaims,
        &admitted_terms_digest()?.to_hex(),
        259_200,
        NOW + 3,
    )?;
    let intent_key =
        crate::trust_control::finding_challenge_coordinator::derive_seller_impair_intent_key(
            &settlement_config()?.chain_id,
            BOND_VAULT_CONTRACT,
            &liability_key,
            &byte_hex64(0xb7),
        );
    let penalty = fixture_slash_penalty()?;
    let penalty_ref = penalty.body_ref()?;
    deployment
        .filings
        .retain_penalty_policy(&penalty_ref, &market_config().market_penalty)?;
    deployment.challenges.record_effect_intent(
        &intent_key,
        chio_store_sqlite::FindingEffectIntentKind::SellerImpair,
        &byte_hex64(0xd1),
        Some(&liability_key),
        true,
        NOW + 5,
    )?;
    // The enforcement root the vault would check the impairment proof
    // against, fenced under the commitment this liability and penalty
    // derive. It is never bound: settlement refuses the impairment first.
    deployment.challenges.record_effect_intent(
        &enforcement_root_intent_key(),
        chio_store_sqlite::FindingEffectIntentKind::RootIntent,
        &sha256_hex(root_intent_commitment(&liability_key, &penalty_ref).as_bytes()),
        Some(&liability_key),
        true,
        NOW + 5,
    )?;
    let retraction_key = byte_hex64(0xc3);
    deployment.challenges.record_effect_intent(
        &retraction_key,
        chio_store_sqlite::FindingEffectIntentKind::Retraction,
        &digest("status retraction"),
        Some(&liability_key),
        true,
        NOW + 5,
    )?;
    let (enforcement, snapshot) = enforcement_pair(
        &liability_key,
        &finding.finding_id,
        &seller,
        &intent_key,
        &penalty_ref,
    )?;
    let penalty_body = &penalty.body;
    let slash = FindingPenaltyOutcome {
        penalty: penalty.clone(),
        penalty_ref,
        evaluation: OpenMarketPenaltyEvaluation {
            listing_id: penalty_body.listing_id.clone(),
            namespace: penalty_body.namespace.clone(),
            fee_schedule_id: penalty_body.fee_schedule_id.clone(),
            charter_id: penalty_body.charter_id.clone(),
            case_id: penalty_body.case_id.clone(),
            penalty_id: penalty_body.penalty_id.clone(),
            governing_operator_id: penalty_body.governing_operator_id.clone(),
            action: penalty_body.action,
            state: penalty_body.state,
            effective_state: OpenMarketPenaltyEffectiveState::BondSlashed,
            evaluated_at: penalty_body.updated_at,
            publication_fee: None,
            dispute_fee: None,
            market_participation_fee: None,
            bond_requirement: None,
            blocks_admission: true,
            findings: Vec::new(),
        },
    };
    let retained = serde_json::json!({
        "enforcement": enforcement.clone(),
        "slash": slash.clone(),
        "finalizationPolicy": market_config().venue_finalization,
        "settlementObserverPolicy": market_config().settlement_observer,
        "sanctionCaseId": FIXTURE_SANCTION_CASE_ID,
        "heldPenaltyId": FIXTURE_HELD_PENALTY_ID,
    });
    let authorization_json = canonical_json_bytes(&retained)?;
    let authorization_sha256 = sha256_hex(&authorization_json);
    let enforcement_bytes = canonical_json_bytes(&enforcement)?;
    deployment.status.begin_finalizing_with_retraction(
        &liability_key,
        FIXTURE_SANCTION_CASE_ID,
        &chio_store_sqlite::FindingFinalizingAuthorizationInput {
            liability_key: &liability_key,
            authorization_json: &authorization_json,
            authorization_sha256: &authorization_sha256,
            recorded_at: NOW + 5,
        },
        &chio_store_sqlite::FindingRetractionIntentInput {
            intent_id: &retraction_key,
            feed_id: "status-feed/venue-challenge",
            operator_id: "status-operator",
            finding_id: &finding.finding_id,
            source: chio_store_sqlite::FindingRetractionIntentSource::Enforcement,
            intent_bytes: &enforcement_bytes,
            issued_at: NOW + 5,
            inclusion_deadline: NOW + 3_605,
            created_at: NOW + 5,
        },
        chio_store_sqlite::FindingRetractionIntentCommitLiveness {
            valid_from: NOW.saturating_sub(60),
            valid_until: NOW + 7_200,
        },
        || Ok(NOW + 5),
    )?;
    Ok(FinalizingLiability {
        deployment,
        coordinator,
        liability_key,
        seller,
        intent_key,
        retraction_key,
        enforcement,
        penalty,
        slash,
        snapshot,
    })
}

impl FinalizingLiability {
    fn authorized(&self) -> Result<AuthorizedImpairment, AnyError> {
        Ok(AuthorizedImpairment {
            enforcement: self.enforcement.clone(),
            enforcement_ref: self.enforcement.body_ref()?,
            slash: self.slash.clone(),
            effect_intent_keys: vec![
                (
                    FindingEffectIntentKind::SellerImpair,
                    self.intent_key.clone(),
                ),
                (
                    FindingEffectIntentKind::RootIntent,
                    enforcement_root_intent_key(),
                ),
                (
                    FindingEffectIntentKind::Retraction,
                    self.retraction_key.clone(),
                ),
            ],
        })
    }

    /// Run the settlement choke point against this head with the given
    /// publisher, reading the chain as the signed snapshot named it.
    fn finalize_observing(
        &self,
        publisher: &dyn FindingImpairmentPublisher,
        now: u64,
    ) -> Result<Result<FindingFinalization, ChallengeCoordinatorError>, AnyError> {
        Ok(self.coordinator.finalize(
            &self.liability_key,
            &self.enforcement,
            &self.penalty,
            &self.snapshot,
            &self.seller,
            &settlement_config()?,
            &settlement_config()?.operator_address,
            &evm_vault_snapshot(),
            &enforcement_anchor_proof(&self.enforcement)?,
            &QualifiedObservations,
            publisher,
            fixture_commit_time(now),
        ))
    }

    /// Bind the enforcement root directly in the store, the durable state
    /// an anchoring step leaves before any impairment dispatch.
    fn bind_enforcement_root(&self) -> TestResult {
        self.deployment.challenges.bind_effect_root(
            &enforcement_root_intent_key(),
            &self.liability_key,
            &chain_hash(0xe1),
            NOW + 6,
        )?;
        Ok(())
    }

    fn intent_state(&self) -> Result<FindingEffectIntentState, AnyError> {
        Ok(self.intent()?.state)
    }

    fn intent(&self) -> Result<chio_store_sqlite::FindingEffectIntentRecord, AnyError> {
        Ok(self
            .deployment
            .challenges
            .get_effect_intent(&self.intent_key)?
            .ok_or("the impairment intent is durable")?)
    }

    fn head(&self) -> Result<chio_store_sqlite::FindingLiabilityRecord, AnyError> {
        Ok(self
            .deployment
            .challenges
            .get_liability(&self.liability_key)?
            .ok_or("liability head is durable")?)
    }
}

/// Domain-keyed identity of the enforcement-root effect the pair binds.
fn enforcement_root_intent_key() -> String {
    byte_hex64(0xc2)
}

/// The penalty-authority-signed slash the manual finalization fixture
/// binds. Its case id is the durable sanction head, so final dispatch can
/// compare the exact authority rather than merely seeing a sanction kind.
fn fixture_slash_penalty() -> Result<SignedOpenMarketPenalty, AnyError> {
    let artifact = OpenMarketPenaltyArtifact {
        schema: OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA.to_string(),
        penalty_id: "market-penalty-finalizing-fixture".to_string(),
        fee_schedule_id: "fee-schedule-finalizing-fixture".to_string(),
        charter_id: "charter-finalizing-fixture".to_string(),
        case_id: FIXTURE_SANCTION_CASE_ID.to_string(),
        governing_operator_id: OPERATOR_ID.to_string(),
        namespace: NAMESPACE.to_string(),
        listing_id: LISTING_ID.to_string(),
        activation_id: None,
        subject_operator_id: Some(OPERATOR_ID.to_string()),
        abuse_class: OpenMarketAbuseClass::FraudulentListing,
        bond_class: OpenMarketBondClass::Listing,
        action: OpenMarketPenaltyAction::SlashBond,
        state: OpenMarketPenaltyState::Enforced,
        penalty_amount: usd(250),
        opened_at: NOW + 4,
        updated_at: NOW + 4,
        expires_at: Some(KEY_VALID_UNTIL),
        evidence_refs: vec![OpenMarketEvidenceReference {
            kind: OpenMarketEvidenceKind::External,
            reference_id: byte_hex64(0xb3),
            uri: None,
            sha256: Some(byte_hex64(0xb4)),
        }],
        supersedes_penalty_id: Some(FIXTURE_HELD_PENALTY_ID.to_string()),
        issued_by: "market@chio.example".to_string(),
        note: None,
    };
    artifact.validate()?;
    Ok(SignedOpenMarketPenalty::sign(
        artifact,
        &schema_signer(33, OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA).test_expect("test schema signer"),
    )?)
}

/// The exact settlement pair the choke point verifies, plus the finding
/// and listing identities the liability head must carry.
fn enforcement_pair(
    liability_key: &str,
    finding_id: &str,
    seller: &PublicKey,
    seller_impair_intent_id: &str,
    penalty_ref: &SignedBodyRef,
) -> Result<
    (
        SignedFindingChallengeEnforcement,
        SignedFindingFinalizedBondSnapshot,
    ),
    AnyError,
> {
    enforcement_pair_at_vault(
        liability_key,
        finding_id,
        seller,
        seller_impair_intent_id,
        penalty_ref,
        &chain_hash(0x44),
    )
}

/// The same pair against a caller-named vault, so a test can present an
/// instruction and observation that agree with each other and with the
/// live contract read while naming a vault the liability never did.
fn enforcement_pair_at_vault(
    liability_key: &str,
    finding_id: &str,
    seller: &PublicKey,
    seller_impair_intent_id: &str,
    penalty_ref: &SignedBodyRef,
    vault_id: &str,
) -> Result<
    (
        SignedFindingChallengeEnforcement,
        SignedFindingFinalizedBondSnapshot,
    ),
    AnyError,
> {
    let mut snapshot = FindingFinalizedBondSnapshot {
        schema: FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1.to_string(),
        snapshot_id: String::new(),
        chain_id: settlement_config()?.chain_id,
        vault_contract: BOND_VAULT_CONTRACT.to_string(),
        vault_id: vault_id.to_string(),
        seller: seller.id(),
        allocation_id: byte_hex64(0xa1),
        locked_amount: 500_000,
        held_amount: 120_000,
        slashed_amount: 0,
        currency: "USD".to_string(),
        block_number: 21_000_000,
        block_hash: chain_hash(0xbb),
        finality_policy: "confirmations>=64".to_string(),
        observed_finality: FindingObservedFinality::Confirmations { depth: 96 },
        operator_key_id: bond_operator_key_id(),
        observed_at: OBSERVED_AT,
    };
    snapshot.snapshot_id = compute_snapshot_id(&snapshot)?;
    let signed_snapshot = SignedExportEnvelope::sign(
        snapshot,
        &schema_signer(34, FindingFinalizedBondSnapshot::SCHEMA_ID)
            .test_expect("test schema signer"),
    )?;
    let mut enforcement = FindingChallengeEnforcement {
        schema: FINDING_CHALLENGE_ENFORCEMENT_SCHEMA_V1.to_string(),
        enforcement_id: String::new(),
        liability_key: liability_key.to_string(),
        finding_id: finding_id.to_string(),
        listing_id: LISTING_ID.to_string(),
        outcome_id: byte_hex64(0xb3),
        outcome_ref: SignedBodyRef::from_hex(&byte_hex64(0xb4))?,
        penalty_ref: *penalty_ref,
        bond_snapshot_ref: signed_snapshot.body_ref()?,
        purchase_snapshot_digest: byte_hex64(0xb6),
        deterministic_allocation_digest: byte_hex64(0xb7),
        seller_allocation_id: byte_hex64(0xa1),
        vault: FindingVaultReference {
            chain_id: settlement_config()?.chain_id,
            vault_contract: BOND_VAULT_CONTRACT.to_string(),
            vault_id: vault_id.to_string(),
        },
        amount: usd(250),
        destinations: vec![
            FindingEnforcementDestination {
                destination: EVM_BUYER_DESTINATION.to_string(),
                amount: usd(150),
            },
            FindingEnforcementDestination {
                destination: EVM_COMMUNITY_FUND.to_string(),
                amount: usd(100),
            },
        ],
        effect_intents: vec![
            FindingEffectIntentBinding {
                kind: chio_finding::FindingEffectIntentKind::SellerImpair,
                intent_id: seller_impair_intent_id.to_string(),
            },
            FindingEffectIntentBinding {
                kind: chio_finding::FindingEffectIntentKind::RootIntent,
                intent_id: enforcement_root_intent_key(),
            },
            FindingEffectIntentBinding {
                kind: chio_finding::FindingEffectIntentKind::Retraction,
                intent_id: byte_hex64(0xc3),
            },
        ],
        penalty_authority_id: "market-penalty".to_owned(),
        penalty_key: key_id(33),
        penalty_key_epoch: PINNED_KEY_EPOCH,
        penalty_valid_from: 1,
        penalty_valid_until: I_JSON_MAX_SAFE_INTEGER,
        penalty_revocation_status_ref: REVOCATION_STATUS_REF.to_owned(),
        finalization_authority_id: "venue-finalization".to_owned(),
        finalization_key: key_id(32),
        finalization_key_epoch: PINNED_KEY_EPOCH,
        finalization_valid_from: 1,
        finalization_valid_until: I_JSON_MAX_SAFE_INTEGER,
        finalization_revocation_status_ref: REVOCATION_STATUS_REF.to_owned(),
        finalized_at: OBSERVED_AT + 100,
    };
    enforcement.enforcement_id = compute_enforcement_id(&enforcement)?;
    Ok((
        SignedExportEnvelope::sign(
            enforcement,
            &schema_signer(32, FindingChallengeEnforcement::SCHEMA_ID)
                .test_expect("test schema signer"),
        )?,
        signed_snapshot,
    ))
}
