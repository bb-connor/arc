use super::*;

use alloy_primitives::U256;
use alloy_sol_types::SolCall;
use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::{
    AuthorityRole, DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};
use chio_core::receipt::lineage::{SignedBodyRef, SignedExportEnvelope};
use chio_core::web3::anchors::{AnchorInclusionProof, Web3OperatorPins};
use chio_finding::{
    compute_enforcement_id, compute_snapshot_id, FindingAuthorityStatus,
    FindingChallengeEnforcement, FindingEffectIntentBinding, FindingEffectIntentKind,
    FindingEnforcementDestination, FindingFinalizedBondSnapshot, FindingObservedFinality,
    FindingVaultReference, SignedFindingAuthorityStatus, SignedFindingChallengeEnforcement,
    SignedFindingFinalizedBondSnapshot, FINDING_AUTHORITY_STATUS_SCHEMA_V1,
    FINDING_CHALLENGE_ENFORCEMENT_SCHEMA_V1, FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1,
};
use chio_open_market::evidence::{OpenMarketEvidenceKind, OpenMarketEvidenceReference};
use chio_open_market::fee_schedule::OpenMarketBondClass;
use chio_open_market::penalty::{
    OpenMarketAbuseClass, OpenMarketPenaltyAction, OpenMarketPenaltyArtifact,
    OpenMarketPenaltyState, SignedOpenMarketPenalty, OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA,
};
use chio_web3_bindings::IChioBondVault;
use std::sync::{Arc, LazyLock};

use crate::{
    EvmBondSnapshot, EvmTransactionReceipt, PreparedEvmCall, SettlementChainConfig,
    SettlementEvidenceConfig, SettlementFinalityStatus, SettlementOracleConfig,
    SettlementPolicyConfig,
};

use chio_test_support::prelude::*;

#[path = "test_anchor_proof.rs"]
mod anchor_proof_fixture;
use anchor_proof_fixture::enforcement_anchor_proof;
#[path = "anchor_publisher_tests.rs"]
mod anchor_publisher_tests;
use anchor_publisher_tests::{plan_reconciliation_with_anchor, plan_with_anchor};

const BOND_VAULT_CONTRACT: &str = "0x621c302d6EC93b7186bEF18dF5D6436C6ea30125";
const CHAIN_ID: &str = "eip155:8453";
const BUYER_DESTINATION: &str = "0x1000000000000000000000000000000000000006";
const COMMUNITY_FUND_DESTINATION: &str = "0x1000000000000000000000000000000000000007";
const OBSERVED_AT: u64 = 1_750_090_000;
const TRUSTED_NOW: u64 = OBSERVED_AT + 500;
const MAX_SNAPSHOT_AGE_SECS: u64 = 3_600;

type VaultMutation = Box<dyn Fn(&mut FindingVaultReference)>;

fn hex64(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn chain_hash(byte: u8) -> String {
    format!("0x{}", hex64(byte))
}

fn assert_confirmed(
    outcome: &FindingImpairmentOutcome,
    expected_intent: &FindingImpairmentIntent,
    expected_tx_hash: &str,
) {
    let FindingImpairmentOutcome::Confirmed { reconciliation } = outcome else {
        panic!("expected confirmed impairment, got {outcome:?}");
    };
    assert_eq!(reconciliation.intent_id(), expected_intent.intent_id);
    assert_eq!(
        reconciliation.liability_key(),
        expected_intent.liability_key
    );
    assert_eq!(reconciliation.tx_hash(), expected_tx_hash);
    assert_eq!(reconciliation.reconciliation_sha256().len(), 64);
}

fn vault_id() -> String {
    chain_hash(0x44)
}

fn finalization_keypair() -> Keypair {
    Keypair::from_seed(&[71; 32])
}

fn observer_keypair() -> Keypair {
    Keypair::from_seed(&[72; 32])
}

fn seller_keypair() -> Keypair {
    Keypair::from_seed(&[73; 32])
}

fn other_seller_keypair() -> Keypair {
    Keypair::from_seed(&[74; 32])
}

fn penalty_keypair() -> Keypair {
    Keypair::from_seed(&[45; 32])
}

fn status_keypair() -> Keypair {
    Keypair::from_seed(&[76; 32])
}

fn usd(units: u64) -> MonetaryAmount {
    MonetaryAmount {
        units,
        currency: "USD".to_string(),
    }
}

fn sample_anchor_proof() -> AnchorInclusionProof {
    anchor_proof_fixture::sample_anchor_proof()
}

fn operator_pins() -> Web3OperatorPins {
    Web3OperatorPins {
        subject: Keypair::from_seed(&[7; 32]).public_key().id(),
        receipt: Keypair::from_seed(&[17; 32]).public_key().id(),
        checkpoint: Keypair::from_seed(&[19; 32]).public_key().id(),
    }
}

// The trusted assignments come from the fixture policy. Never enroll a
// signer, seller or operator selected by the input under test.
fn fixture_keys() -> &'static DisjointRoleKeys {
    static KEYS: LazyLock<DisjointRoleKeys> = LazyLock::new(|| {
        DisjointRoleKeys::from_pins([
            (AuthorityRole::Subject, finalization_keypair().public_key()),
            (AuthorityRole::Subject, observer_keypair().public_key()),
            (AuthorityRole::Subject, seller_keypair().public_key()),
            (AuthorityRole::Subject, other_seller_keypair().public_key()),
            (AuthorityRole::Subject, status_keypair().public_key()),
            (
                AuthorityRole::GovernanceAuthority,
                penalty_keypair().public_key(),
            ),
            (
                AuthorityRole::Subject,
                Keypair::from_seed(&[7; 32]).public_key(),
            ),
            (
                AuthorityRole::Receipt,
                Keypair::from_seed(&[17; 32]).public_key(),
            ),
            (
                AuthorityRole::Checkpoint,
                Keypair::from_seed(&[19; 32]).public_key(),
            ),
            (
                AuthorityRole::Capability,
                Keypair::from_seed(&[9; 32]).public_key(),
            ),
            (
                AuthorityRole::TrustServiceAttestation,
                Keypair::from_seed(&[21; 32]).public_key(),
            ),
        ])
        .test_expect("fixture roles are distinct")
    });
    &KEYS
}

fn sample_config() -> SettlementChainConfig {
    let rpc_url = "http://127.0.0.1:8545".to_string();
    let policy = SettlementPolicyConfig::default();
    SettlementChainConfig {
        chain_id: CHAIN_ID.to_owned(),
        network_name: "Devnet".to_string(),
        egress_contract: crate::settlement_devnet_rpc_egress_contract(&rpc_url)
            .test_expect("devnet egress contract"),
        rpc_url,
        escrow_contract: "0x69011eD3D9792Ea93595EeBd919EE621764B19e0".to_string(),
        bond_vault_contract: BOND_VAULT_CONTRACT.to_string(),
        anchor_registry_contract: "0x1000000000000000000000000000000000000001".to_owned(),
        operator_address: "0x1111111111111111111111111111111111111111".to_owned(),
        operator_key_id: operator_pins().subject,
        release_key_store: crate::SettlementReleaseKeyStoreConfig {
            database_path: "/var/lib/chio/release-keys.sqlite".into(),
            marker_path: "/var/lib/chio/release-keys.marker".into(),
        },
        settlement_token_symbol: "mUSDC".to_string(),
        settlement_token_address: "0x735F1Ba389D9D350501dB8FBbB5b52477DcaddA8".to_string(),
        oracle: SettlementOracleConfig::default(),
        evidence_substrate: SettlementEvidenceConfig::default(),
        policy,
        kernel_authority: crate::SettlementKernelAuthority {
            trusted_receipt_signers: [operator_pins().receipt].into_iter().collect(),
        },
        trusted_capital_issuers: [Keypair::from_seed(&[9; 32]).public_key().id()]
            .into_iter()
            .collect(),
        trusted_bond_issuers: [Keypair::from_seed(&[21; 32]).public_key().id()]
            .into_iter()
            .collect(),
    }
}

fn operator_address() -> String {
    sample_config().operator_address
}

fn snapshot_body() -> FindingFinalizedBondSnapshot {
    let mut snapshot = FindingFinalizedBondSnapshot {
        schema: FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1.to_string(),
        snapshot_id: String::new(),
        chain_id: CHAIN_ID.to_owned(),
        vault_contract: BOND_VAULT_CONTRACT.to_string(),
        vault_id: vault_id(),
        seller: seller_keypair().public_key().id(),
        allocation_id: hex64(0xa1),
        locked_amount: 500_000,
        held_amount: 120_000,
        slashed_amount: 0,
        currency: "USD".to_string(),
        block_number: 21_000_000,
        block_hash: chain_hash(0xbb),
        finality_policy: "confirmations>=64".to_string(),
        observed_finality: FindingObservedFinality::Confirmations { depth: 96 },
        operator_key_id: operator_pins().subject,
        observed_at: OBSERVED_AT,
    };
    snapshot.snapshot_id = compute_snapshot_id(&snapshot).test_expect("snapshot id computes");
    snapshot
}

fn sign<T: chio_core::receipt::lineage::SignedExportPayload + Clone>(
    body: T,
    keypair: &Keypair,
) -> SignedExportEnvelope<T> {
    let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(keypair.clone()));
    SignedExportEnvelope::sign(body, &signer).test_expect("Subject envelope signs")
}

fn sign_penalty(body: OpenMarketPenaltyArtifact) -> SignedOpenMarketPenalty {
    let signer = RoleSigner::new(
        AuthorityRole::GovernanceAuthority,
        Arc::new(penalty_keypair()),
    );
    SignedOpenMarketPenalty::sign(body, &signer).test_expect("GovernanceAuthority penalty signs")
}

fn sample_body_ref(byte: u8) -> SignedBodyRef {
    SignedBodyRef::from_hex(&hex64(byte)).test_expect("canonical body reference")
}

fn enforcement_body(bond_snapshot_ref: SignedBodyRef) -> FindingChallengeEnforcement {
    FindingChallengeEnforcement {
        schema: FINDING_CHALLENGE_ENFORCEMENT_SCHEMA_V1.to_string(),
        enforcement_id: String::new(),
        liability_key: hex64(0xb1),
        finding_id: hex64(0xb2),
        listing_id: "listing-42".to_string(),
        outcome_id: hex64(0xb3),
        outcome_ref: sample_body_ref(0xb4),
        penalty_ref: sample_body_ref(0xb5),
        bond_snapshot_ref,
        purchase_snapshot_digest: hex64(0xb6),
        deterministic_allocation_digest: hex64(0xb7),
        seller_allocation_id: hex64(0xa1),
        vault: FindingVaultReference {
            chain_id: CHAIN_ID.to_owned(),
            vault_contract: BOND_VAULT_CONTRACT.to_string(),
            vault_id: vault_id(),
        },
        amount: usd(250),
        destinations: vec![
            FindingEnforcementDestination {
                destination: BUYER_DESTINATION.to_string(),
                amount: usd(150),
            },
            FindingEnforcementDestination {
                destination: COMMUNITY_FUND_DESTINATION.to_string(),
                amount: usd(100),
            },
        ],
        effect_intents: vec![
            FindingEffectIntentBinding {
                kind: FindingEffectIntentKind::SellerImpair,
                intent_id: expected_seller_impair_intent_id(),
            },
            FindingEffectIntentBinding {
                kind: FindingEffectIntentKind::RootIntent,
                intent_id: hex64(0xc2),
            },
            FindingEffectIntentBinding {
                kind: FindingEffectIntentKind::Retraction,
                intent_id: hex64(0xc3),
            },
        ],
        penalty_authority_id: "market-penalty".to_owned(),
        penalty_key: penalty_keypair().public_key().id(),
        penalty_key_epoch: 1,
        penalty_valid_from: 1,
        penalty_valid_until: 1_800_000_000,
        penalty_revocation_status_ref: "revocations/market-penalty".to_owned(),
        finalization_authority_id: "venue-finalization".to_owned(),
        finalization_key: finalization_keypair().public_key().id(),
        finalization_key_epoch: 1,
        finalization_valid_from: 1,
        finalization_valid_until: 1_800_000_000,
        finalization_revocation_status_ref: "revocations/venue-finalization".to_owned(),
        finalized_at: 1_750_090_100,
    }
}

fn expected_seller_impair_intent_id() -> String {
    chio_finding::derive_seller_impair_intent_id(
        CHAIN_ID,
        BOND_VAULT_CONTRACT,
        &hex64(0xb1),
        &hex64(0xb7),
    )
}

fn penalty_for(enforcement: &FindingChallengeEnforcement) -> SignedOpenMarketPenalty {
    sign_penalty(OpenMarketPenaltyArtifact {
        schema: OPEN_MARKET_PENALTY_ARTIFACT_SCHEMA.to_string(),
        penalty_id: "penalty-42".to_string(),
        fee_schedule_id: "fees-42".to_string(),
        charter_id: "charter-42".to_string(),
        case_id: "case-42".to_string(),
        governing_operator_id: "operator-42".to_string(),
        namespace: "cognition-market".to_string(),
        listing_id: enforcement.listing_id.clone(),
        activation_id: None,
        subject_operator_id: Some("seller-42".to_string()),
        abuse_class: OpenMarketAbuseClass::FraudulentListing,
        bond_class: OpenMarketBondClass::Listing,
        action: OpenMarketPenaltyAction::SlashBond,
        state: OpenMarketPenaltyState::Enforced,
        penalty_amount: enforcement.amount.clone(),
        opened_at: 100,
        updated_at: 100,
        expires_at: None,
        evidence_refs: vec![OpenMarketEvidenceReference {
            kind: OpenMarketEvidenceKind::External,
            reference_id: enforcement.outcome_id.clone(),
            uri: None,
            sha256: Some(enforcement.outcome_ref.to_hex()),
        }],
        supersedes_penalty_id: Some("hold-42".to_string()),
        issued_by: "market-penalty".to_string(),
        note: None,
    })
}

fn enforcement_bound_to_penalty(
    mut enforcement: FindingChallengeEnforcement,
    penalty: &SignedOpenMarketPenalty,
) -> SignedFindingChallengeEnforcement {
    enforcement.penalty_ref = penalty.body_ref().test_expect("penalty reference computes");
    enforcement.enforcement_id.clear();
    enforcement.enforcement_id =
        compute_enforcement_id(&enforcement).test_expect("enforcement id computes");
    sign(enforcement, &finalization_keypair())
}

fn penalty_status_at(
    enforcement: &FindingChallengeEnforcement,
    observed_at: u64,
) -> SignedFindingAuthorityStatus {
    sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: enforcement.penalty_revocation_status_ref.clone(),
            authority_id: enforcement.penalty_authority_id.clone(),
            key: enforcement.penalty_key,
            key_epoch: enforcement.penalty_key_epoch,
            revoked_from: None,
            observed_at,
        },
        &status_keypair(),
    )
}

fn finalization_status_at(
    enforcement: &FindingChallengeEnforcement,
    observed_at: u64,
) -> SignedFindingAuthorityStatus {
    sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: enforcement.finalization_revocation_status_ref.clone(),
            authority_id: enforcement.finalization_authority_id.clone(),
            key: enforcement.finalization_key,
            key_epoch: enforcement.finalization_key_epoch,
            revoked_from: None,
            observed_at,
        },
        &status_keypair(),
    )
}

fn observer_status_at(observed_at: u64) -> SignedFindingAuthorityStatus {
    sign(
        FindingAuthorityStatus {
            schema: FINDING_AUTHORITY_STATUS_SCHEMA_V1.to_string(),
            status_ref: "revocations/settlement-observer".to_owned(),
            authority_id: "settlement-observer".to_owned(),
            key: observer_keypair().public_key().id(),
            key_epoch: 1,
            revoked_from: None,
            observed_at,
        },
        &status_keypair(),
    )
}

/// Sign a snapshot, bind an enforcement to its signed body reference, apply the
/// case-specific mutation, then re-derive the content-addressed id so every
/// negative case differs only in the field under test.
fn pair_from(
    snapshot: FindingFinalizedBondSnapshot,
    snapshot_signer: &Keypair,
    enforcement_signer: &Keypair,
    mutate: impl FnOnce(&mut FindingChallengeEnforcement),
) -> (
    SignedFindingChallengeEnforcement,
    SignedFindingFinalizedBondSnapshot,
) {
    let signed_snapshot = sign(snapshot, snapshot_signer);
    let snapshot_ref = signed_snapshot
        .body_ref()
        .test_expect("snapshot reference computes");
    let mut enforcement = enforcement_body(snapshot_ref);
    mutate(&mut enforcement);
    let penalty = penalty_for(&enforcement);
    enforcement.penalty_ref = penalty.body_ref().test_expect("penalty reference computes");
    enforcement.enforcement_id =
        compute_enforcement_id(&enforcement).test_expect("enforcement id computes");
    (sign(enforcement, enforcement_signer), signed_snapshot)
}

fn default_pair() -> (
    SignedFindingChallengeEnforcement,
    SignedFindingFinalizedBondSnapshot,
) {
    pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |_| {},
    )
}

fn default_pins() -> FindingEnforcementPins {
    FindingEnforcementPins {
        finalization_authority: finalization_keypair().public_key().id(),
        settlement_observer: observer_keypair().public_key().id(),
        seller: seller_keypair().public_key().id(),
        operator_key_id: operator_pins().subject,
        finality_requirement: FindingFinalityRequirement::Confirmations { min_depth: 64 },
        max_snapshot_age_secs: MAX_SNAPSHOT_AGE_SECS,
    }
}

fn default_dispatch_policy_at(observed_at: u64) -> FindingDispatchPolicy {
    FindingDispatchPolicy {
        penalty_authority: FindingPenaltyAuthorityPolicy {
            authority_id: "market-penalty".to_owned(),
            key: penalty_keypair().public_key().id(),
            key_epoch: 1,
            valid_from: 1,
            valid_until: 1_800_000_000,
            revocation_status_ref: "revocations/market-penalty".to_owned(),
        },
        finalization_authority: FindingPenaltyAuthorityPolicy {
            authority_id: "venue-finalization".to_owned(),
            key: finalization_keypair().public_key().id(),
            key_epoch: 1,
            valid_from: 1,
            valid_until: 1_800_000_000,
            revocation_status_ref: "revocations/venue-finalization".to_owned(),
        },
        settlement_observer: FindingPenaltyAuthorityPolicy {
            authority_id: "settlement-observer".to_owned(),
            key: observer_keypair().public_key().id(),
            key_epoch: 1,
            valid_from: 1,
            valid_until: 1_800_000_000,
            revocation_status_ref: "revocations/settlement-observer".to_owned(),
        },
        settlement_observer_status: observer_status_at(observed_at),
        authority_status_authority: status_keypair().public_key().id(),
        max_authority_status_age_secs: MAX_SNAPSHOT_AGE_SECS,
        expected_sanction_case_id: "case-42".to_owned(),
        expected_held_penalty_id: "hold-42".to_owned(),
        allowed_destinations: [
            BUYER_DESTINATION.to_string(),
            COMMUNITY_FUND_DESTINATION.to_string(),
        ]
        .into_iter()
        .collect(),
    }
}

fn default_dispatch_policy() -> FindingDispatchPolicy {
    default_dispatch_policy_at(TRUSTED_NOW)
}

fn verify_pair(
    enforcement: &SignedFindingChallengeEnforcement,
    snapshot: &SignedFindingFinalizedBondSnapshot,
    pins: &FindingEnforcementPins,
    trusted_now_secs: u64,
) -> Result<VerifiedFindingEnforcement, SettlementError> {
    let penalty = penalty_for(&enforcement.body);
    let status = penalty_status_at(&enforcement.body, trusted_now_secs);
    let finalization_status = finalization_status_at(&enforcement.body, trusted_now_secs);
    verify_finding_enforcement(
        enforcement,
        &penalty,
        &status,
        &finalization_status,
        snapshot,
        pins,
        &default_dispatch_policy_at(trusted_now_secs),
        trusted_now_secs,
        fixture_keys(),
    )
}

fn verify_default() -> Result<VerifiedFindingEnforcement, SettlementError> {
    let (enforcement, snapshot) = default_pair();
    verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW)
}

fn verified() -> VerifiedFindingEnforcement {
    verify_default().test_expect("matching enforcement pair verifies")
}

fn vault_snapshot() -> EvmBondSnapshot {
    EvmBondSnapshot {
        vault_id: vault_id(),
        principal_address: "0x1000000000000000000000000000000000000005".to_string(),
        operator_key_id: operator_pins().subject,
        expires_at: 1_800_000_000,
        observed_at: 1_799_999_000,
        locked_minor_units: 5_000_000,
        reserve_requirement_minor_units: 1_000_000,
        reserve_requirement_ratio_bps: 2_000,
        slashed_minor_units: 0,
        settled: false,
        withdrawn: false,
    }
}

fn planned() -> PlannedFindingImpairment {
    let verified = verified();
    plan_with_anchor(
        &sample_config(),
        &verified,
        &operator_address(),
        &vault_snapshot(),
        &enforcement_anchor_proof(&verified),
    )
    .test_expect("verified enforcement plans an impairment")
}

fn reconciliation_planned() -> PlannedFindingImpairmentReconciliation {
    let (enforcement, snapshot) = default_pair();
    let verified = verify_finding_enforcement_for_reconciliation(
        &enforcement,
        &snapshot,
        &default_pins(),
        OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS + 1,
        fixture_keys(),
    )
    .test_expect("confirmed recovery authenticates its aged snapshot");
    let proof = enforcement_anchor_proof(verified.verified());
    plan_reconciliation_with_anchor(
        &sample_config(),
        &verified,
        &operator_address(),
        &vault_snapshot(),
        &proof,
    )
    .test_expect("confirmed recovery reconstructs its frozen impairment")
}

fn receipt(tx_hash: &str, to_address: &str, status: bool) -> EvmTransactionReceipt {
    EvmTransactionReceipt {
        tx_hash: tx_hash.to_string(),
        block_number: 21_000_100,
        block_hash: chain_hash(0xcc),
        status,
        from_address: operator_address(),
        to_address: to_address.to_string(),
        gas_used: 120_000,
        observed_at: 1_750_090_500,
        logs: Vec::new(),
    }
}

fn stored_matching(planned: &PlannedFindingImpairment) -> StoredImpairmentTransaction {
    let tx_hash = chain_hash(0xde);
    let to_address = planned.call().to_address.clone();
    StoredImpairmentTransaction {
        chain_id: planned.intent().chain_id.clone(),
        receipt: Some(receipt(&tx_hash, &to_address, true)),
        finality: Some(SettlementFinalityStatus::Finalized),
        input_data: Some(planned.call().data.clone()),
        to_address,
        tx_hash,
    }
}

fn mutated_input(
    planned: &PlannedFindingImpairment,
    mutate: impl FnOnce(&mut IChioBondVault::settleBondCall),
) -> String {
    let bytes = hex::decode(planned.call().data.trim_start_matches("0x"))
        .test_expect("prepared call data is hex");
    let mut call = IChioBondVault::settleBondCall::abi_decode(&bytes)
        .test_expect("prepared call data decodes");
    mutate(&mut call);
    format!("0x{}", hex::encode(call.abi_encode()))
}

// This is an independent, untrusted re-read. It never grants authority and
// never copies the operator from a request or the signed snapshot.
fn observation() -> FindingBondObservationRecheck {
    FindingBondObservationRecheck {
        block_hash: Some(chain_hash(0xbb)),
        observed_finality: FindingObservedFinality::Confirmations { depth: 96 },
        operator_key_id: Keypair::from_seed(&[7; 32]).public_key().id(),
    }
}

fn classify_observation(
    snapshot: &FindingFinalizedBondSnapshot,
    observed: &FindingBondObservationRecheck,
) -> FindingBondObservationVerdict {
    let pins = default_pins();
    super::verify::classify_bond_observation(
        snapshot,
        &pins.operator_key_id,
        pins.finality_requirement,
        observed,
    )
}

fn assert_rejected<T: std::fmt::Debug>(result: Result<T, SettlementError>, needle: &str) {
    let error = result.test_expect_err("verification should reject");
    let message = error.to_string();
    assert!(
        message.contains(needle),
        "expected rejection mentioning `{needle}`, got: {message}"
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn verify_finding_enforcement_accepts_a_matching_pair() {
    let verified = verified();

    assert_eq!(verified.enforcement().amount, usd(250));
    assert_eq!(verified.live_allocated_collateral(), 380_000);
    assert_eq!(
        verified.seller_impair_intent_id(),
        expected_seller_impair_intent_id()
    );
    assert_eq!(
        verified.bond_snapshot_body_ref(),
        verified.enforcement().bond_snapshot_ref
    );
    assert_ne!(
        verified.enforcement_body_ref(),
        verified.bond_snapshot_body_ref()
    );
}

#[test]
fn dispatch_rejects_a_finalization_selected_seller_impairment_id() {
    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| {
            enforcement
                .effect_intents
                .iter_mut()
                .find(|intent| intent.kind == FindingEffectIntentKind::SellerImpair)
                .test_expect("seller-impairment binding")
                .intent_id = hex64(0xc1);
        },
    );

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "seller-impairment intent id does not match the independently derived effect key",
    );
}

#[test]
fn dispatch_rejects_a_destination_outside_operator_policy() {
    let (enforcement, snapshot) = default_pair();
    let policy = FindingDispatchPolicy {
        allowed_destinations: [COMMUNITY_FUND_DESTINATION.to_string()]
            .into_iter()
            .collect(),
        ..default_dispatch_policy()
    };

    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "not operator-allowlisted",
    );
}

#[test]
fn dispatch_rejects_an_unbound_or_revoked_penalty() {
    let (enforcement, snapshot) = default_pair();
    let pins = default_pins();
    let mut unbound_body = penalty_for(&enforcement.body).body;
    unbound_body.penalty_id = "penalty-substitute".to_string();
    let unbound = sign_penalty(unbound_body);
    let live_status = penalty_status_at(&enforcement.body, TRUSTED_NOW);
    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &unbound,
            &live_status,
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &default_dispatch_policy(),
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "does not bind the presented penalty",
    );

    let revoked_status = sign(
        FindingAuthorityStatus {
            revoked_from: Some(100),
            ..live_status.body
        },
        &status_keypair(),
    );
    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &revoked_status,
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &default_dispatch_policy(),
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "was revoked when the penalty was signed",
    );
}

#[test]
fn dispatch_penalty_must_bind_the_finding_outcome() {
    let (baseline, snapshot) = default_pair();
    let pins = default_pins();
    let policy = default_dispatch_policy();

    let mut wrong_class_body = penalty_for(&baseline.body).body;
    wrong_class_body.abuse_class = OpenMarketAbuseClass::UnverifiableListingBehavior;
    let wrong_class = sign_penalty(wrong_class_body);
    let wrong_class_enforcement = enforcement_bound_to_penalty(baseline.body.clone(), &wrong_class);
    assert_rejected(
        verify_finding_enforcement(
            &wrong_class_enforcement,
            &wrong_class,
            &penalty_status_at(&wrong_class_enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&wrong_class_enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "does not authorize this enforcement",
    );

    let mut wrong_reference_body = penalty_for(&baseline.body).body;
    wrong_reference_body.evidence_refs = vec![OpenMarketEvidenceReference {
        kind: OpenMarketEvidenceKind::GovernanceCase,
        reference_id: "case-42".to_string(),
        uri: None,
        sha256: None,
    }];
    let wrong_reference = sign_penalty(wrong_reference_body);
    let wrong_reference_enforcement =
        enforcement_bound_to_penalty(baseline.body.clone(), &wrong_reference);
    assert_rejected(
        verify_finding_enforcement(
            &wrong_reference_enforcement,
            &wrong_reference,
            &penalty_status_at(&wrong_reference_enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&wrong_reference_enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "does not bind the adjudicated challenge outcome",
    );

    let mut substituted_outcome_body = penalty_for(&baseline.body).body;
    substituted_outcome_body.evidence_refs[0].reference_id = hex64(0xee);
    substituted_outcome_body.evidence_refs[0].sha256 = Some(hex64(0xef));
    let substituted_outcome = sign_penalty(substituted_outcome_body);
    let substituted_outcome_enforcement =
        enforcement_bound_to_penalty(baseline.body, &substituted_outcome);
    assert_rejected(
        verify_finding_enforcement(
            &substituted_outcome_enforcement,
            &substituted_outcome,
            &penalty_status_at(&substituted_outcome_enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&substituted_outcome_enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "does not bind the adjudicated challenge outcome",
    );
}

#[test]
fn dispatch_requires_the_retained_penalty_authority_policy() {
    let (enforcement, snapshot) = default_pair();
    let policy = FindingDispatchPolicy {
        penalty_authority: FindingPenaltyAuthorityPolicy {
            authority_id: "attacker-selected-penalty".to_owned(),
            ..default_dispatch_policy().penalty_authority
        },
        ..default_dispatch_policy()
    };

    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "does not match retained governance policy",
    );
}

#[test]
fn dispatch_requires_the_retained_appeal_lineage() {
    let (baseline, snapshot) = default_pair();
    let pins = default_pins();
    let policy = default_dispatch_policy();

    let mutations: [fn(&mut OpenMarketPenaltyArtifact); 2] = [
        |penalty: &mut OpenMarketPenaltyArtifact| {
            penalty.case_id = "unrelated-case".to_string();
        },
        |penalty: &mut OpenMarketPenaltyArtifact| {
            penalty.supersedes_penalty_id = Some("unrelated-hold".to_string());
        },
    ];
    for mutate in mutations {
        let mut penalty_body = penalty_for(&baseline.body).body;
        mutate(&mut penalty_body);
        let penalty = sign_penalty(penalty_body);
        let enforcement = enforcement_bound_to_penalty(baseline.body.clone(), &penalty);
        assert_rejected(
            verify_finding_enforcement(
                &enforcement,
                &penalty,
                &penalty_status_at(&enforcement.body, TRUSTED_NOW),
                &finalization_status_at(&enforcement.body, TRUSTED_NOW),
                &snapshot,
                &pins,
                &policy,
                TRUSTED_NOW,
                fixture_keys(),
            ),
            "retained appeal lineage",
        );
    }
}

#[test]
fn dispatch_requires_retained_live_finalization_authority() {
    let (enforcement, snapshot) = default_pair();
    let penalty = penalty_for(&enforcement.body);
    let penalty_status = penalty_status_at(&enforcement.body, TRUSTED_NOW);
    let policy = FindingDispatchPolicy {
        finalization_authority: FindingPenaltyAuthorityPolicy {
            authority_id: "attacker-selected-finalization".to_owned(),
            ..default_dispatch_policy().finalization_authority
        },
        ..default_dispatch_policy()
    };
    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty,
            &penalty_status,
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "retained governance policy",
    );

    let revoked_status = sign(
        FindingAuthorityStatus {
            revoked_from: Some(enforcement.body.finalized_at),
            ..finalization_status_at(&enforcement.body, TRUSTED_NOW).body
        },
        &status_keypair(),
    );
    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty,
            &penalty_status,
            &revoked_status,
            &snapshot,
            &default_pins(),
            &default_dispatch_policy(),
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "finalization authority was revoked",
    );
}

#[test]
fn dispatch_rejects_a_penalty_that_expired_while_finalizing() {
    let (signed_enforcement, snapshot) = default_pair();
    let mut penalty_body = penalty_for(&signed_enforcement.body).body;
    penalty_body.expires_at = Some(TRUSTED_NOW);
    let penalty = sign_penalty(penalty_body);
    let mut enforcement = signed_enforcement.body;
    enforcement.penalty_ref = penalty.body_ref().test_expect("penalty reference computes");
    enforcement.enforcement_id.clear();
    enforcement.enforcement_id =
        compute_enforcement_id(&enforcement).test_expect("enforcement id computes");
    let enforcement = sign(enforcement, &finalization_keypair());

    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty,
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &default_dispatch_policy(),
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "expired before dispatch",
    );
}

#[test]
fn finalized_bond_snapshot_rejects_schema_out_of_range_integers() {
    const OUTSIDE_I_JSON: u64 = 1_u64 << 53;

    let mut locked = snapshot_body();
    locked.locked_amount = OUTSIDE_I_JSON;
    let mut depth = snapshot_body();
    depth.observed_finality = FindingObservedFinality::Confirmations {
        depth: OUTSIDE_I_JSON,
    };
    let mut block = snapshot_body();
    block.block_number = OUTSIDE_I_JSON;
    let mut held = snapshot_body();
    held.held_amount = OUTSIDE_I_JSON;
    let mut slashed = snapshot_body();
    slashed.slashed_amount = OUTSIDE_I_JSON;
    let mut observed = snapshot_body();
    observed.observed_at = OUTSIDE_I_JSON;

    for (snapshot, field) in [
        (locked, "locked_amount"),
        (depth, "observed_finality.depth"),
        (block, "block_number"),
        (held, "held_amount"),
        (slashed, "slashed_amount"),
        (observed, "observed_at"),
    ] {
        let error = snapshot
            .validate()
            .test_expect_err("schema-out-of-range integer is rejected");
        assert!(
            error.to_string().contains(field),
            "expected {field} rejection, got {error}"
        );
    }
}

#[test]
fn role_substitution_is_rejected_in_both_directions() {
    let pins = default_pins();

    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &observer_keypair(),
        |_| {},
    );
    assert_rejected(
        verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
        "enforcement does not match the pinned finalization authority",
    );

    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &finalization_keypair(),
        &finalization_keypair(),
        |_| {},
    );
    assert_rejected(
        verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
        "bond snapshot does not match the pinned settlement observer",
    );
}

#[test]
fn pins_reject_one_key_reused_across_two_roles() {
    let cases = [
        (
            FindingEnforcementPins {
                settlement_observer: finalization_keypair().public_key().id(),
                ..default_pins()
            },
            "finalization_authority and settlement_observer",
        ),
        (
            FindingEnforcementPins {
                seller: finalization_keypair().public_key().id(),
                ..default_pins()
            },
            "finalization_authority and seller",
        ),
        (
            FindingEnforcementPins {
                seller: observer_keypair().public_key().id(),
                ..default_pins()
            },
            "settlement_observer and seller",
        ),
    ];

    let (enforcement, snapshot) = default_pair();
    for (pins, needle) in cases {
        assert_rejected(
            verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
            needle,
        );
    }
}

#[test]
fn dispatch_policy_rejects_penalty_and_finalization_key_reuse() {
    let (enforcement, snapshot) = default_pair();
    let mut policy = default_dispatch_policy();
    policy.penalty_authority.key = policy.finalization_authority.key;

    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "penalty and finalization authorities must be distinct keys",
    );
}

#[test]
fn revoked_settlement_observer_cannot_authorize_a_fresh_snapshot() {
    let (enforcement, snapshot) = default_pair();
    let mut policy = default_dispatch_policy();
    let mut status = policy.settlement_observer_status.body.clone();
    status.revoked_from = Some(OBSERVED_AT);
    policy.settlement_observer_status = sign(status, &status_keypair());

    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &default_pins(),
            &policy,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "settlement observer is revoked",
    );
    assert_rejected(
        verify_finding_collateral_snapshot(
            &snapshot,
            &observer_keypair().public_key().id(),
            FindingSettlementObserverEvidence {
                retained_policy: &policy.settlement_observer,
                signed_status: &policy.settlement_observer_status,
                status_authority: &policy.authority_status_authority,
                seller: &seller_keypair().public_key().id(),
                operator_key_id: &operator_pins().subject,
                max_status_age_secs: policy.max_authority_status_age_secs,
            },
            FindingFinalityRequirement::Confirmations { min_depth: 64 },
            MAX_SNAPSHOT_AGE_SECS,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "settlement observer is revoked",
    );
}

#[test]
fn standalone_snapshot_rejects_an_observer_as_its_own_status_signer() {
    let (_, snapshot) = default_pair();
    let policy = default_dispatch_policy();
    let observer = observer_keypair();
    let forged_status = sign(policy.settlement_observer_status.body.clone(), &observer);

    assert_rejected(
        verify_finding_collateral_snapshot(
            &snapshot,
            &observer.public_key().id(),
            FindingSettlementObserverEvidence {
                retained_policy: &policy.settlement_observer,
                signed_status: &forged_status,
                status_authority: &observer.public_key().id(),
                seller: &seller_keypair().public_key().id(),
                operator_key_id: &operator_pins().subject,
                max_status_age_secs: policy.max_authority_status_age_secs,
            },
            FindingFinalityRequirement::Confirmations { min_depth: 64 },
            MAX_SNAPSHOT_AGE_SECS,
            TRUSTED_NOW,
            fixture_keys(),
        ),
        "settlement observer, seller and status signer must be distinct keys",
    );
}

#[test]
fn pins_reject_a_zero_observation_age_bound() {
    let pins = FindingEnforcementPins {
        max_snapshot_age_secs: 0,
        ..default_pins()
    };
    let (enforcement, snapshot) = default_pair();

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
        "max_snapshot_age_secs must be nonzero",
    );
}

#[test]
fn pins_reject_a_zero_confirmation_requirement() {
    let (enforcement, snapshot) = default_pair();
    for min_depth in [0, 1_u64 << 53] {
        let pins = FindingEnforcementPins {
            finality_requirement: FindingFinalityRequirement::Confirmations { min_depth },
            ..default_pins()
        };
        assert_rejected(
            verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
            "finding finality confirmation depth must be a positive JSON safe integer",
        );
    }
    FindingFinalityRequirement::Confirmations {
        min_depth: (1_u64 << 53) - 1,
    }
    .validate()
    .test_expect("maximum safe depth is accepted");
}

#[test]
fn a_snapshot_the_enforcement_does_not_bind_is_rejected() {
    let (enforcement, _) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| enforcement.bond_snapshot_ref = sample_body_ref(0xee),
    );
    let (_, snapshot) = default_pair();

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "does not bind the presented snapshot",
    );
}

#[test]
fn a_vault_mismatch_is_rejected() {
    let cases: [VaultMutation; 3] = [
        Box::new(|vault| vault.chain_id = "eip155:1".to_string()),
        Box::new(|vault| {
            vault.vault_contract = "0x00000000000000000000000000000000000000bd".to_string();
        }),
        Box::new(|vault| vault.vault_id = chain_hash(0x45)),
    ];

    for mutate in cases {
        let (enforcement, snapshot) = pair_from(
            snapshot_body(),
            &observer_keypair(),
            &finalization_keypair(),
            |enforcement| mutate(&mut enforcement.vault),
        );
        assert_rejected(
            verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
            "vault does not match the enforcement vault",
        );
    }
}

#[test]
fn an_allocation_mismatch_is_rejected() {
    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| enforcement.seller_allocation_id = hex64(0xa2),
    );

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "allocation_id does not match",
    );
}

#[test]
fn a_seller_outside_the_pinned_liability_head_is_rejected() {
    let mut body = snapshot_body();
    body.seller = other_seller_keypair().public_key().id();
    body.snapshot_id = compute_snapshot_id(&body).test_expect("snapshot id computes");
    let (enforcement, snapshot) =
        pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "seller does not match the pinned seller",
    );
}

#[test]
fn observed_finality_that_misses_its_policy_is_rejected() {
    let cases = [
        (
            "confirmations>=64".to_string(),
            FindingObservedFinality::Confirmations { depth: 63 },
            FindingFinalityRequirement::Confirmations { min_depth: 64 },
        ),
        (
            "confirmations>=64".to_string(),
            FindingObservedFinality::Finalized,
            FindingFinalityRequirement::Confirmations { min_depth: 64 },
        ),
        (
            "finalized".to_string(),
            FindingObservedFinality::Confirmations { depth: 96 },
            FindingFinalityRequirement::Deterministic,
        ),
    ];

    for (policy, observed, finality_requirement) in cases {
        let mut body = snapshot_body();
        body.finality_policy = policy;
        body.observed_finality = observed;
        body.snapshot_id = compute_snapshot_id(&body).test_expect("snapshot id computes");
        let (enforcement, snapshot) =
            pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});
        let pins = FindingEnforcementPins {
            finality_requirement,
            ..default_pins()
        };
        assert_rejected(
            verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW),
            "observed finality does not satisfy",
        );
    }
}

#[test]
fn an_observer_cannot_choose_a_shallower_finality_policy() {
    let mut body = snapshot_body();
    body.finality_policy = "confirmations>=1".to_string();
    body.observed_finality = FindingObservedFinality::Confirmations { depth: 1 };
    body.snapshot_id = compute_snapshot_id(&body).test_expect("snapshot id computes");
    let (enforcement, snapshot) =
        pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "does not match the pinned finality requirement",
    );
}

#[test]
fn a_finality_policy_outside_the_closed_vocabulary_is_rejected() {
    for policy in ["probabilistic", "confirmations>=", "confirmations>=064"] {
        let mut body = snapshot_body();
        body.finality_policy = policy.to_string();
        body.snapshot_id = compute_snapshot_id(&body).test_expect("snapshot id computes");
        let (enforcement, snapshot) =
            pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});
        let error = verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW)
            .test_expect_err("unknown finality policy should reject");
        assert!(
            error.to_string().contains("finality policy"),
            "unexpected rejection for `{policy}`: {error}"
        );
    }
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn a_deterministic_policy_and_observation_verify() {
    let mut body = snapshot_body();
    body.finality_policy = "finalized".to_string();
    body.observed_finality = FindingObservedFinality::Finalized;
    body.snapshot_id = compute_snapshot_id(&body).test_expect("snapshot id computes");
    let (enforcement, snapshot) =
        pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});

    let pins = FindingEnforcementPins {
        finality_requirement: FindingFinalityRequirement::Deterministic,
        ..default_pins()
    };
    verify_pair(&enforcement, &snapshot, &pins, TRUSTED_NOW)
        .test_expect("deterministic finality verifies");
}

#[test]
fn an_amount_above_the_live_collateral_is_rejected() {
    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| {
            enforcement.amount = usd(400_000);
            enforcement.destinations[0].amount = usd(240_000);
            enforcement.destinations[1].amount = usd(160_000);
        },
    );

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "exceeds the live allocated collateral",
    );
}

#[test]
fn a_currency_outside_the_snapshot_currency_is_rejected() {
    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| {
            enforcement.amount.currency = "EUR".to_string();
            for destination in &mut enforcement.destinations {
                destination.amount.currency = "EUR".to_string();
            }
        },
    );

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "currency does not match the bond snapshot currency",
    );
}

#[test]
fn destinations_that_do_not_sum_to_the_amount_are_rejected() {
    let (enforcement, snapshot) = pair_from(
        snapshot_body(),
        &observer_keypair(),
        &finalization_keypair(),
        |enforcement| enforcement.destinations[1].amount = usd(90),
    );

    assert_rejected(
        verify_pair(&enforcement, &snapshot, &default_pins(), TRUSTED_NOW),
        "destinations",
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn a_stale_or_future_dated_snapshot_is_rejected() {
    let (enforcement, snapshot) = default_pair();
    let pins = default_pins();

    assert_rejected(
        verify_pair(
            &enforcement,
            &snapshot,
            &pins,
            OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS + 1,
        ),
        "older than the configured maximum observation age",
    );
    assert_rejected(
        verify_pair(
            &pair_from(
                snapshot_body(),
                &observer_keypair(),
                &finalization_keypair(),
                |body| body.finalized_at = OBSERVED_AT - 2,
            )
            .0,
            &snapshot,
            &pins,
            OBSERVED_AT - 1,
        ),
        "observed after the trusted current time",
    );
    verify_pair(
        &enforcement,
        &snapshot,
        &pins,
        OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS,
    )
    .test_expect("a snapshot exactly at the age bound still verifies");
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn confirmed_reconciliation_authenticates_an_aged_snapshot_without_renewing_dispatch() {
    let (enforcement, snapshot) = default_pair();
    let pins = default_pins();
    let stale_now = OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS + 1;

    verify_finding_enforcement_for_reconciliation(
        &enforcement,
        &snapshot,
        &pins,
        stale_now,
        fixture_keys(),
    )
    .test_expect("confirmed recovery may recheck the originally authenticated block");
    assert_rejected(
        verify_finding_enforcement_for_reconciliation(
            &enforcement,
            &snapshot,
            &pins,
            OBSERVED_AT - 1,
            fixture_keys(),
        ),
        "observed after the trusted current time",
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn plan_finding_impairment_freezes_the_authorized_call() {
    let planned = planned();
    let intent = planned.intent();

    assert_eq!(intent.intent_id, expected_seller_impair_intent_id());
    assert_eq!(intent.liability_key, hex64(0xb1));
    assert_eq!(intent.amount, usd(250));
    assert_eq!(intent.slash_amount_minor_units, 2_500_000);
    assert_eq!(intent.vault_id, vault_id());
    assert_eq!(intent.chain_id, sample_config().chain_id);
    assert_eq!(
        parse_evm_address(&intent.target_contract, "target").test_expect("target parses"),
        parse_evm_address(BOND_VAULT_CONTRACT, "vault").test_expect("vault parses")
    );
    assert_eq!(
        intent
            .destinations
            .iter()
            .map(|destination| destination.destination.as_str())
            .collect::<Vec<_>>(),
        vec![BUYER_DESTINATION, COMMUNITY_FUND_DESTINATION]
    );
    assert_eq!(intent.destinations[0].share_minor_units, 1_500_000);
    assert_eq!(intent.destinations[1].share_minor_units, 1_000_000);
    assert_eq!(
        intent
            .destinations
            .iter()
            .map(|destination| destination.share_minor_units)
            .sum::<u128>(),
        intent.slash_amount_minor_units
    );
    assert_eq!(planned.prepared().evidence_hash, intent.evidence_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn plan_rejects_a_vault_snapshot_from_another_vault() {
    let mut foreign = vault_snapshot();
    foreign.vault_id = chain_hash(0x45);
    let verified = verified();

    let error = plan_with_anchor(
        &sample_config(),
        &verified,
        &operator_address(),
        &foreign,
        &enforcement_anchor_proof(&verified),
    )
    .test_expect_err("a foreign vault must not be impaired");

    assert!(
        error.to_string().contains("vault_id does not match"),
        "unexpected rejection: {error}"
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn plan_rejects_operator_key_drift_between_the_snapshot_and_the_chain() {
    let mut drifted = vault_snapshot();
    drifted.operator_key_id = KeyId::from_bytes([0x22; 32]);
    let verified = verified();

    let error = plan_with_anchor(
        &sample_config(),
        &verified,
        &operator_address(),
        &drifted,
        &enforcement_anchor_proof(&verified),
    )
    .test_expect_err("operator key drift must not be impaired");

    assert!(
        error
            .to_string()
            .contains("operator_key_hash does not match"),
        "unexpected rejection: {error}"
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn plan_rejects_a_config_that_does_not_match_the_snapshot() {
    let verified = verified();

    let mut wrong_chain = sample_config();
    wrong_chain.chain_id = "eip155:1".to_string();
    let error = plan_with_anchor(
        &wrong_chain,
        &verified,
        &operator_address(),
        &vault_snapshot(),
        &enforcement_anchor_proof(&verified),
    )
    .test_expect_err("a foreign chain must not be impaired");
    assert!(
        error.to_string().contains("chain_id does not match"),
        "unexpected rejection: {error}"
    );

    let mut wrong_vault_contract = sample_config();
    wrong_vault_contract.bond_vault_contract =
        "0x00000000000000000000000000000000000000bd".to_string();
    let error = plan_with_anchor(
        &wrong_vault_contract,
        &verified,
        &operator_address(),
        &vault_snapshot(),
        &enforcement_anchor_proof(&verified),
    )
    .test_expect_err("a foreign vault contract must not be impaired");
    assert!(
        error
            .to_string()
            .contains("bond_vault_contract does not match"),
        "unexpected rejection: {error}"
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn a_matching_finalized_transaction_confirms() {
    let planned = planned();
    let stored = stored_matching(&planned);

    let outcome = reconcile_finding_impairment(
        planned.intent(),
        &FindingImpairmentAttempt::Observed {
            stored: stored.clone(),
        },
    );

    assert_confirmed(&outcome, planned.intent(), &stored.tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn a_matching_transaction_hash_is_retained_in_canonical_form() {
    let planned = planned();
    let mut stored = stored_matching(&planned);
    let canonical_tx_hash = stored.tx_hash.clone();
    stored.tx_hash = stored.tx_hash.trim_start_matches("0x").to_ascii_uppercase();

    let outcome = reconcile_finding_impairment(
        planned.intent(),
        &FindingImpairmentAttempt::Observed { stored },
    );

    assert_confirmed(&outcome, planned.intent(), &canonical_tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn evidence_already_used_with_a_matching_stored_transaction_confirms() {
    let planned = planned();
    let stored = stored_matching(&planned);

    let outcome = reconcile_finding_impairment(
        planned.intent(),
        &FindingImpairmentAttempt::Rejected {
            rejection: FindingVaultRejection::EvidenceAlreadyUsed,
            stored: Some(stored.clone()),
        },
    );

    assert_confirmed(&outcome, planned.intent(), &stored.tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn evidence_already_used_without_a_stored_transaction_quarantines() {
    let planned = planned();

    let outcome = reconcile_finding_impairment(
        planned.intent(),
        &FindingImpairmentAttempt::Rejected {
            rejection: FindingVaultRejection::EvidenceAlreadyUsed,
            stored: None,
        },
    );

    assert_eq!(
        outcome,
        FindingImpairmentOutcome::Quarantined {
            reason: FindingImpairmentQuarantine::StoredTransactionMissing
        }
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn evidence_already_used_with_an_insufficient_observation_quarantines() {
    let planned = planned();
    let base = stored_matching(&planned);

    let mut missing_receipt = base.clone();
    missing_receipt.receipt = None;
    let mut unassessed = base.clone();
    unassessed.finality = None;
    let mut unfinalized = base.clone();
    unfinalized.finality = Some(SettlementFinalityStatus::AwaitingConfirmations);
    let mut reorged = base.clone();
    reorged.finality = Some(SettlementFinalityStatus::Reorged);
    let mut reverted = base.clone();
    reverted.receipt = Some(receipt(&base.tx_hash, &base.to_address, false));
    let mut foreign_receipt = base.clone();
    foreign_receipt.receipt = Some(receipt(&chain_hash(0xdf), &base.to_address, true));
    let mut malformed_matching_hash = base.clone();
    malformed_matching_hash.tx_hash = "0x".to_string();
    malformed_matching_hash.receipt = Some(receipt("0x", &base.to_address, true));
    let mut foreign_chain = base.clone();
    foreign_chain.chain_id = "eip155:1".to_string();
    let mut foreign_target = base.clone();
    foreign_target.to_address = "0x00000000000000000000000000000000000000bd".to_string();
    let mut no_input = base.clone();
    no_input.input_data = None;
    let mut undecodable = base.clone();
    undecodable.input_data = Some("0xdeadbeef".to_string());

    let cases = [
        (missing_receipt, FindingImpairmentQuarantine::ReceiptMissing),
        (unassessed, FindingImpairmentQuarantine::ReceiptNotFinalized),
        (
            unfinalized,
            FindingImpairmentQuarantine::ReceiptNotFinalized,
        ),
        (reorged, FindingImpairmentQuarantine::ReceiptNotFinalized),
        (reverted, FindingImpairmentQuarantine::ReceiptReverted),
        (
            foreign_receipt,
            FindingImpairmentQuarantine::ReceiptTransactionMismatch,
        ),
        (
            malformed_matching_hash,
            FindingImpairmentQuarantine::ReceiptTransactionMismatch,
        ),
        (foreign_chain, FindingImpairmentQuarantine::ChainMismatch),
        (foreign_target, FindingImpairmentQuarantine::TargetMismatch),
        (
            no_input,
            FindingImpairmentQuarantine::EvidenceProvenanceUnavailable,
        ),
        (undecodable, FindingImpairmentQuarantine::UndecodableInput),
    ];

    for (stored, reason) in cases {
        let outcome = reconcile_finding_impairment(
            planned.intent(),
            &FindingImpairmentAttempt::Rejected {
                rejection: FindingVaultRejection::EvidenceAlreadyUsed,
                stored: Some(stored),
            },
        );
        assert_eq!(
            outcome,
            FindingImpairmentOutcome::Quarantined { reason },
            "expected quarantine {reason:?}"
        );
    }
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn evidence_already_used_with_mismatched_decoded_input_quarantines() {
    let planned = planned();
    let base = stored_matching(&planned);
    let other_beneficiary = Address::from_str("0x1000000000000000000000000000000000000009")
        .test_expect("address parses");

    let inputs = [
        mutated_input(&planned, |call| {
            call.vaultId =
                parse_chain_hash(&chain_hash(0x45), "vault").test_expect("vault id parses")
        }),
        mutated_input(&planned, |call| {
            call.evidenceHash =
                parse_chain_hash(&chain_hash(0x46), "evidence").test_expect("evidence parses");
        }),
        mutated_input(&planned, |call| {
            call.slashAmount = U256::from(2_400_000_u64)
        }),
        mutated_input(&planned, |call| {
            call.beneficiaries[0] = other_beneficiary;
        }),
        mutated_input(&planned, |call| {
            call.shares[0] = U256::from(1_400_000_u64);
            call.shares[1] = U256::from(1_100_000_u64);
        }),
        mutated_input(&planned, |call| {
            call.beneficiaries.swap(0, 1);
            call.shares.swap(0, 1);
        }),
        mutated_input(&planned, |call| {
            call.beneficiaries.truncate(1);
            call.shares.truncate(1);
        }),
    ];

    for input in inputs {
        let mut stored = base.clone();
        stored.input_data = Some(input);
        let outcome = reconcile_finding_impairment(
            planned.intent(),
            &FindingImpairmentAttempt::Rejected {
                rejection: FindingVaultRejection::EvidenceAlreadyUsed,
                stored: Some(stored),
            },
        );
        assert_eq!(
            outcome,
            FindingImpairmentOutcome::Quarantined {
                reason: FindingImpairmentQuarantine::DecodedInputMismatch
            }
        );
    }
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn other_vault_rejections_fail_without_claiming_a_slash() {
    let planned = planned();
    let rejections = [
        FindingVaultRejection::BondNotLive,
        FindingVaultRejection::InvalidEvidence,
        FindingVaultRejection::InvalidSlashDistribution,
        FindingVaultRejection::VaultPaused,
        FindingVaultRejection::TransferFailed,
    ];

    for rejection in rejections {
        let outcome = reconcile_finding_impairment(
            planned.intent(),
            &FindingImpairmentAttempt::Rejected {
                rejection,
                stored: Some(stored_matching(&planned)),
            },
        );
        assert_eq!(
            outcome,
            FindingImpairmentOutcome::Failed { reason: rejection }
        );
    }
}

struct StubPublisher {
    fenced_intent_id: String,
    expected_call_data: String,
    attempt: FindingImpairmentAttempt,
}

struct ReconciliationOnlyPublisher {
    fenced_intent_id: String,
    expected_call_data: String,
    attempt: FindingImpairmentAttempt,
}

impl FindingImpairmentPublisher for ReconciliationOnlyPublisher {
    fn publish(
        &self,
        _intent: &FindingImpairmentIntent,
        _call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        Err(FindingImpairmentPublishError::Permanent(
            "reconciliation attempted a new dispatch".to_string(),
        ))
    }

    fn observe(
        &self,
        intent: &FindingImpairmentIntent,
        call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        if intent.intent_id != self.fenced_intent_id || call.data != self.expected_call_data {
            return Err(FindingImpairmentPublishError::Permanent(
                "reconciliation changed the frozen impairment".to_string(),
            ));
        }
        Ok(self.attempt.clone())
    }
}

impl FindingImpairmentPublisher for StubPublisher {
    fn publish(
        &self,
        intent: &FindingImpairmentIntent,
        call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        if intent.intent_id != self.fenced_intent_id {
            return Err(FindingImpairmentPublishError::IntentNotFenced(
                intent.intent_id.clone(),
            ));
        }
        if call.data != self.expected_call_data {
            return Err(FindingImpairmentPublishError::Permanent(
                "dispatched call does not match the fenced intent".to_string(),
            ));
        }
        Ok(self.attempt.clone())
    }

    fn observe(
        &self,
        intent: &FindingImpairmentIntent,
        call: &PreparedEvmCall,
    ) -> Result<FindingImpairmentAttempt, FindingImpairmentPublishError> {
        if intent.intent_id != self.fenced_intent_id {
            return Err(FindingImpairmentPublishError::IntentNotFenced(
                intent.intent_id.clone(),
            ));
        }
        if call.data != self.expected_call_data {
            return Err(FindingImpairmentPublishError::Permanent(
                "observed call does not match the fenced intent".to_string(),
            ));
        }
        Ok(self.attempt.clone())
    }
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn the_publisher_seam_dispatches_the_frozen_call_and_reconciles_it() {
    let planned = planned();
    let stored = stored_matching(&planned);
    let publisher = StubPublisher {
        fenced_intent_id: planned.intent().intent_id.clone(),
        expected_call_data: planned.call().data.clone(),
        attempt: FindingImpairmentAttempt::Observed {
            stored: stored.clone(),
        },
    };

    let outcome =
        dispatch_finding_impairment(&planned, &publisher).test_expect("a fenced intent dispatches");

    assert_confirmed(&outcome, planned.intent(), &stored.tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn the_publisher_seam_reobserves_the_frozen_call_without_dispatch() {
    let planned = planned();
    let stored = stored_matching(&planned);
    let publisher = StubPublisher {
        fenced_intent_id: planned.intent().intent_id.clone(),
        expected_call_data: planned.call().data.clone(),
        attempt: FindingImpairmentAttempt::Observed {
            stored: stored.clone(),
        },
    };

    let outcome = reobserve_finding_impairment(&planned, &publisher)
        .test_expect("a stored transaction can be re-observed");

    assert_confirmed(&outcome, planned.intent(), &stored.tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn reconciliation_authority_can_only_observe_the_frozen_call() {
    let planned = reconciliation_planned();
    let inner = planned.planned();
    let stored = stored_matching(inner);
    let publisher = ReconciliationOnlyPublisher {
        fenced_intent_id: planned.intent().intent_id.clone(),
        expected_call_data: inner.call().data.clone(),
        attempt: FindingImpairmentAttempt::Observed {
            stored: stored.clone(),
        },
    };

    let outcome = reobserve_finding_impairment_for_reconciliation(&planned, &publisher)
        .test_expect("reconciliation observes without dispatching");

    assert_confirmed(&outcome, planned.intent(), &stored.tx_hash);
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn an_unfenced_intent_never_reaches_reconciliation() {
    let planned = planned();
    let publisher = StubPublisher {
        fenced_intent_id: hex64(0xcf),
        expected_call_data: planned.call().data.clone(),
        attempt: FindingImpairmentAttempt::Observed {
            stored: stored_matching(&planned),
        },
    };

    let error = dispatch_finding_impairment(&planned, &publisher)
        .test_expect_err("an unfenced intent must not dispatch");

    assert!(matches!(
        error,
        FindingImpairmentPublishError::IntentNotFenced(_)
    ));
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn a_publisher_report_that_does_not_match_the_intent_quarantines() {
    let planned = planned();
    let mut stored = stored_matching(&planned);
    stored.input_data = Some(mutated_input(&planned, |call| {
        call.slashAmount = U256::from(1_u8);
    }));
    let publisher = StubPublisher {
        fenced_intent_id: planned.intent().intent_id.clone(),
        expected_call_data: planned.call().data.clone(),
        attempt: FindingImpairmentAttempt::Observed { stored },
    };

    let outcome = dispatch_finding_impairment(&planned, &publisher)
        .test_expect("the publisher reports an attempt");

    assert_eq!(
        outcome,
        FindingImpairmentOutcome::Quarantined {
            reason: FindingImpairmentQuarantine::DecodedInputMismatch
        }
    );
}

#[test]
#[ignore = "pq-cutover-B8: f2-bond-snapshot B8c, no authenticated allocation hold source"]
fn an_unchanged_observation_stays_qualified() {
    let verified = verified();
    let mut observed = observation();
    // The optional prefix applies to the chain hash alone. Operator identity
    // always uses a typed KeyId.
    observed.block_hash = Some(hex64(0xbb));

    let verdict = recheck_finding_bond_observation(&verified, &observed);

    assert_eq!(verdict, FindingBondObservationVerdict::Qualified);
    assert!(verdict.is_qualified());
}

#[test]
fn a_reorged_block_hash_returns_to_reconciliation() {
    let snapshot = snapshot_body();

    let mut moved = observation();
    moved.block_hash = Some(chain_hash(0xba));
    let verdict = classify_observation(&snapshot, &moved);
    assert_eq!(
        verdict,
        FindingBondObservationVerdict::Reorged {
            expected_block_hash: snapshot.block_hash.clone(),
            observed_block_hash: Some(chain_hash(0xba)),
        }
    );
    assert!(!verdict.is_qualified());

    let mut gone = observation();
    gone.block_hash = None;
    assert_eq!(
        classify_observation(&snapshot, &gone),
        FindingBondObservationVerdict::Reorged {
            expected_block_hash: snapshot.block_hash.clone(),
            observed_block_hash: None,
        }
    );
}

#[test]
fn a_regressed_confirmation_depth_returns_to_reconciliation() {
    let snapshot = snapshot_body();
    for depth in [0, 63, 1_u64 << 53] {
        let mut observed = observation();
        observed.observed_finality = FindingObservedFinality::Confirmations { depth };
        assert_eq!(
            classify_observation(&snapshot, &observed),
            FindingBondObservationVerdict::FinalityRegressed {
                required: FindingFinalityRequirement::Confirmations { min_depth: 64 },
                observed: FindingObservedFinality::Confirmations { depth },
            }
        );
    }
}

#[test]
fn an_operator_rotation_or_deactivation_returns_to_reconciliation() {
    let snapshot = snapshot_body();
    let mut changed = observation();
    changed.operator_key_id = Keypair::from_seed(&[77; 32]).public_key().id();
    let mismatch = classify_observation(&snapshot, &changed);
    assert_eq!(
        mismatch,
        FindingBondObservationVerdict::OperatorTermsMismatch
    );
    assert!(!mismatch.is_qualified());
    // Neither matching a substituted observation nor a local policy
    // rotation can change the operator originally committed to these terms.
    let pins = default_pins();
    let mut replacement = snapshot.clone();
    replacement.operator_key_id = changed.operator_key_id;
    replacement.snapshot_id = compute_snapshot_id(&replacement).test_expect("replacement id");
    assert_eq!(classify_observation(&replacement, &observation()), mismatch);
    assert_eq!(classify_observation(&replacement, &changed), mismatch);
    assert_eq!(
        super::verify::classify_bond_observation(
            &snapshot,
            &changed.operator_key_id,
            pins.finality_requirement,
            &observation(),
        ),
        mismatch
    );

    let zero = KeyId::from_bytes([0; 32]);
    changed.operator_key_id = zero;
    replacement.operator_key_id = zero;
    replacement.snapshot_id =
        compute_snapshot_id(&replacement).test_expect("zero operator snapshot id");
    assert_eq!(classify_observation(&snapshot, &changed), mismatch);
    assert_eq!(
        super::verify::classify_bond_observation(
            &replacement,
            &zero,
            pins.finality_requirement,
            &changed,
        ),
        mismatch
    );

    // Withdrawn registry fields cannot stand in for local operator policy.
    for (field, value) in [
        (
            "identityRegistryRecord",
            serde_json::json!("registry/operators/venue-43"),
        ),
        ("operatorKeyHash", serde_json::json!(chain_hash(0x22))),
        ("operatorKeyEpoch", serde_json::json!(4)),
        ("operatorActive", serde_json::json!(false)),
        ("operatorActive", serde_json::json!(true)),
    ] {
        let mut wire = serde_json::to_value(observation()).test_expect("observation JSON");
        wire.as_object_mut()
            .test_expect("observation object")
            .insert(field.to_owned(), value);
        assert!(
            serde_json::from_value::<FindingBondObservationRecheck>(wire).is_err(),
            "{field}"
        );
    }
}

#[test]
fn matching_observation_without_an_authenticated_hold_is_not_qualified() {
    let snapshot = snapshot_body();
    let mut observed = observation();
    for hash in [chain_hash(0xbb), hex64(0xbb)] {
        observed.block_hash = Some(hash);
        let verdict = classify_observation(&snapshot, &observed);
        assert_eq!(
            verdict,
            FindingBondObservationVerdict::AllocationHoldUnavailable
        );
        assert!(!verdict.is_qualified());
    }
}

#[test]
fn bond_operator_substitution_refuses_dispatch_collateral_and_recovery_before_lookup() {
    use std::cell::Cell;
    struct CountingKeys(Cell<usize>);

    impl RoleKeyResolver for CountingKeys {
        fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
            self.0.set(self.0.get() + 1);
            fixture_keys().resolve(role, id)
        }
    }

    let pins = default_pins();
    let policy = default_dispatch_policy();
    let keys = CountingKeys(Cell::new(0));
    let mut body = snapshot_body();
    body.operator_key_id = Keypair::from_seed(&[77; 32]).public_key().id();
    body.snapshot_id = compute_snapshot_id(&body).test_expect("substituted operator snapshot id");
    let (enforcement, snapshot) =
        pair_from(body, &observer_keypair(), &finalization_keypair(), |_| {});
    chio_finding::verify_signed_finalized_bond_snapshot(
        &snapshot,
        &pins.settlement_observer,
        fixture_keys(),
    )
    .test_expect("the authentic observer signed the substituted operator");
    chio_finding::verify_signed_challenge_enforcement(
        &enforcement,
        &pins.finalization_authority,
        fixture_keys(),
    )
    .test_expect("the authentic finalizer bound the substituted snapshot");

    let reason = "bond snapshot operator_key_id differs from the pinned operator";
    assert_rejected(
        verify_finding_enforcement(
            &enforcement,
            &penalty_for(&enforcement.body),
            &penalty_status_at(&enforcement.body, TRUSTED_NOW),
            &finalization_status_at(&enforcement.body, TRUSTED_NOW),
            &snapshot,
            &pins,
            &policy,
            TRUSTED_NOW,
            &keys,
        ),
        reason,
    );
    assert_rejected(
        verify_finding_collateral_snapshot(
            &snapshot,
            &pins.settlement_observer,
            FindingSettlementObserverEvidence {
                retained_policy: &policy.settlement_observer,
                signed_status: &policy.settlement_observer_status,
                status_authority: &policy.authority_status_authority,
                seller: &pins.seller,
                operator_key_id: &pins.operator_key_id,
                max_status_age_secs: policy.max_authority_status_age_secs,
            },
            pins.finality_requirement,
            pins.max_snapshot_age_secs,
            TRUSTED_NOW,
            &keys,
        ),
        reason,
    );
    assert_rejected(
        verify_finding_enforcement_for_reconciliation(
            &enforcement,
            &snapshot,
            &pins,
            TRUSTED_NOW,
            &keys,
        ),
        reason,
    );
    assert_eq!(keys.0.get(), 0);
}

#[test]
fn signed_references_survive_resigning_without_granting_live_or_historical_authority() {
    let pins = default_pins();
    let (enforcement, snapshot) = default_pair();
    let renewed_snapshot = sign(snapshot.body.clone(), &observer_keypair());
    let renewed_enforcement = sign(enforcement.body.clone(), &finalization_keypair());
    let penalty = penalty_for(&enforcement.body);
    let renewed_penalty = penalty_for(&enforcement.body);
    let snapshot_ref = snapshot.body_ref().test_expect("snapshot reference");
    let enforcement_ref = enforcement.body_ref().test_expect("enforcement reference");
    let penalty_ref = penalty.body_ref().test_expect("penalty reference");
    assert_ne!(snapshot.signature, renewed_snapshot.signature);
    assert_ne!(enforcement.signature, renewed_enforcement.signature);
    assert_ne!(penalty.signature, renewed_penalty.signature);
    for artifact in [&snapshot, &renewed_snapshot] {
        chio_finding::verify_signed_finalized_bond_snapshot(
            artifact,
            &pins.settlement_observer,
            fixture_keys(),
        )
        .test_expect("both signed observations verify under the retained observer");
    }
    assert_eq!(
        renewed_snapshot.body_ref().test_expect("renewed snapshot"),
        snapshot_ref
    );
    assert_eq!(
        renewed_enforcement
            .body_ref()
            .test_expect("renewed enforcement"),
        enforcement_ref
    );
    assert_eq!(
        renewed_penalty.body_ref().test_expect("renewed penalty"),
        penalty_ref
    );
    for artifact in [penalty, renewed_penalty] {
        artifact
            .verify(fixture_keys())
            .test_expect("both penalties verify");
    }
    assert_eq!(enforcement.body.bond_snapshot_ref, snapshot_ref);
    assert_eq!(enforcement.body.penalty_ref, penalty_ref);
    assert_ne!(enforcement_ref, snapshot_ref);

    for artifact in [&enforcement, &renewed_enforcement] {
        let parameters = finding_enforcement_anchor_parameters_for_artifact(artifact)
            .test_expect("read exact mediated anchor parameters");
        assert_eq!(
            parameters.get("enforcement_body_ref"),
            Some(&serde_json::json!(enforcement_ref))
        );
        assert_eq!(
            parameters.get("penalty_body_ref"),
            Some(&serde_json::json!(penalty_ref))
        );
        assert!(matches!(
            verify_pair(artifact, &renewed_snapshot, &pins, TRUSTED_NOW),
            Err(SettlementError::FindingAllocationHoldUnavailable)
        ));
        assert!(matches!(
            verify_finding_enforcement_for_reconciliation(
                artifact,
                &renewed_snapshot,
                &pins,
                OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS + 1,
                fixture_keys(),
            ),
            Err(SettlementError::FindingAllocationHoldUnavailable)
        ));
    }
}

#[test]
fn snapshot_clock_boundaries_apply_even_without_an_authenticated_hold() {
    let (enforcement, snapshot) = default_pair();
    let pins = default_pins();
    let boundary = OBSERVED_AT + MAX_SNAPSHOT_AGE_SECS;
    assert!(matches!(
        verify_pair(&enforcement, &snapshot, &pins, boundary),
        Err(SettlementError::FindingAllocationHoldUnavailable)
    ));
    assert_rejected(
        verify_pair(&enforcement, &snapshot, &pins, boundary + 1),
        "older than the configured maximum observation age",
    );
    let recover = |now| {
        verify_finding_enforcement_for_reconciliation(
            &enforcement,
            &snapshot,
            &pins,
            now,
            fixture_keys(),
        )
    };
    assert_rejected(
        recover(OBSERVED_AT - 1),
        "observed after the trusted current time",
    );
    assert!(matches!(
        recover(boundary + 1),
        Err(SettlementError::FindingAllocationHoldUnavailable)
    ));
}

#[test]
fn observation_recheck_requires_object_operator_and_explicit_block_presence() {
    let mut observed = observation();
    observed.block_hash = None;
    let wire = serde_json::to_value(&observed).test_expect("encode missing block");
    let decoded: FindingBondObservationRecheck = serde_json::from_value(wire.clone())
        .test_expect("an explicit null represents a missing block");
    assert_eq!(decoded, observed);
    assert_eq!(
        wire.get("operatorKeyId"),
        Some(&serde_json::json!(operator_pins().subject.to_hex()))
    );
    for field in ["blockHash", "observedFinality", "operatorKeyId"] {
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .test_expect("observation object")
            .remove(field)
            .test_expect("required field");
        assert!(
            serde_json::from_value::<FindingBondObservationRecheck>(missing).is_err(),
            "{field}"
        );
    }
    let positional = serde_json::json!([
        observed.block_hash,
        observed.observed_finality,
        observed.operator_key_id,
    ]);
    assert!(serde_json::from_value::<FindingBondObservationRecheck>(positional).is_err());
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!(format!("0x{}", operator_pins().subject.to_hex())),
    ] {
        let mut malformed = wire.clone();
        malformed
            .as_object_mut()
            .test_expect("observation object")
            .insert("operatorKeyId".to_string(), invalid);
        assert!(serde_json::from_value::<FindingBondObservationRecheck>(malformed).is_err());
    }
}
