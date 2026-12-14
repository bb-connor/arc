//! A settlement dispatch signed by enrolled ML-DSA keys. Approval and x402
//! tests read its fields; issuer trust is checked by the dispatch tests.

use std::sync::Arc;

use chio_core::capability::scope::MonetaryAmount;
use chio_core::credit::{
    CapitalBookQuery, CapitalBookSourceKind, CapitalExecutionAuthorityStep,
    CapitalExecutionInstructionAction, CapitalExecutionInstructionArtifact,
    CapitalExecutionInstructionSupportBoundary, CapitalExecutionIntendedState,
    CapitalExecutionRail, CapitalExecutionRailKind, CapitalExecutionReconciledState,
    CapitalExecutionRole, CapitalExecutionWindow, SignedCapitalExecutionInstruction,
    CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::web3::settlement::{
    Web3SettlementDispatchArtifact, Web3SettlementSupportBoundary,
    CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA,
};
use chio_core::web3::trust_profile::Web3SettlementPath;
use chio_test_support::prelude::*;

const BENEFICIARY: &str = "0x2222222222222222222222222222222222222222";

fn signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

fn instruction_key() -> Keypair {
    Keypair::from_seed(&[73; 32])
}

fn authority_step(
    role: CapitalExecutionRole,
    seed: u8,
    note: &str,
) -> CapitalExecutionAuthorityStep {
    let principal = Keypair::from_seed(&[seed; 32]).public_key().id();
    CapitalExecutionAuthorityStep::signed(
        role,
        &principal,
        &signer(AuthorityRole::Subject, seed),
        1_743_292_790,
        1_743_293_800,
        Some(note.to_owned()),
    )
    .test_unwrap()
}

fn instruction_body(capability: Option<String>) -> CapitalExecutionInstructionArtifact {
    let custodian = Keypair::from_seed(&[75; 32]).public_key().id();
    CapitalExecutionInstructionArtifact {
        schema: CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA.to_owned(),
        instruction_id: "cei-web3-1".to_owned(),
        issued_at: 1_743_292_800,
        query: CapitalBookQuery {
            agent_subject: Some("subject-1".to_owned()),
            capability_id: capability,
            ..CapitalBookQuery::default()
        },
        subject_key: "subject-1".to_owned(),
        source_id: "capital-source:facility:facility-1".to_owned(),
        source_kind: CapitalBookSourceKind::FacilityCommitment,
        governed_receipt_id: Some("rcpt-web3-1".to_owned()),
        completion_flow_row_id: Some("economic-completion-flow:rcpt-web3-1".to_owned()),
        action: CapitalExecutionInstructionAction::TransferFunds,
        owner_role: CapitalExecutionRole::OperatorTreasury,
        counterparty_role: CapitalExecutionRole::AgentCounterparty,
        counterparty_id: "subject-1".to_owned(),
        amount: Some(MonetaryAmount {
            units: 150,
            currency: "USD".to_owned(),
        }),
        authority_chain: vec![
            authority_step(
                CapitalExecutionRole::OperatorTreasury,
                74,
                "governed release",
            ),
            authority_step(CapitalExecutionRole::Custodian, 75, "official web3 stack"),
        ],
        execution_window: CapitalExecutionWindow {
            not_before: 1_743_292_800,
            not_after: 1_743_293_800,
        },
        rail: CapitalExecutionRail {
            kind: CapitalExecutionRailKind::Web3,
            rail_id: "base-mainnet-usdc".to_owned(),
            custody_provider_id: custodian.to_hex(),
            source_account_ref: Some("vault:facility-main".to_owned()),
            destination_account_ref: Some(BENEFICIARY.to_owned()),
            jurisdiction: Some("US".to_owned()),
        },
        intended_state: CapitalExecutionIntendedState::PendingExecution,
        reconciled_state: CapitalExecutionReconciledState::NotObserved,
        related_instruction_id: None,
        observed_execution: None,
        support_boundary: CapitalExecutionInstructionSupportBoundary {
            capital_book_authoritative: true,
            external_execution_authoritative: false,
            automatic_dispatch_supported: true,
            custody_neutral_instruction_supported: false,
        },
        evidence_refs: Vec::new(),
        description: "release escrow over the official web3 rail".to_owned(),
    }
}

fn sign_instruction(
    body: CapitalExecutionInstructionArtifact,
) -> SignedCapitalExecutionInstruction {
    let signed = SignedCapitalExecutionInstruction::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(instruction_key())),
    )
    .test_unwrap();
    let keys =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, instruction_key().public_key())])
            .test_unwrap();
    signed.clone().verify(&keys).test_unwrap();
    signed
}

pub fn fixture() -> Web3SettlementDispatchArtifact {
    let operator = Keypair::from_seed(&[76; 32]).public_key().id();
    let mut dispatch = Web3SettlementDispatchArtifact {
        schema: CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA.to_owned(),
        dispatch_id: "dispatch-web3-1".to_owned(),
        issued_at: 1_743_292_800,
        trust_profile_id: "chio.official-web3-stack".to_owned(),
        contract_package_id: "chio.official-web3-contracts".to_owned(),
        chain_id: "eip155:8453".to_owned(),
        capital_instruction: sign_instruction(instruction_body(None)),
        bond: None,
        settlement_path: Web3SettlementPath::ReleaseAuthorization,
        settlement_amount: MonetaryAmount {
            units: 150,
            currency: "USD".to_owned(),
        },
        escrow_id: "escrow-web3-1".to_owned(),
        escrow_contract: "0x1000000000000000000000000000000000000002".to_owned(),
        bond_vault_contract: "0x1000000000000000000000000000000000000003".to_owned(),
        settlement_token_address: "0x735F1Ba389D9D350501dB8FBbB5b52477DcaddA8".to_owned(),
        beneficiary_address: BENEFICIARY.to_owned(),
        // The retained Web3 field carries the raw operator Subject KeyId.
        operator_key_hash: format!("0x{}", operator.to_hex()),
        support_boundary: Web3SettlementSupportBoundary {
            real_dispatch_supported: true,
            anchor_proof_required: true,
            oracle_evidence_required_for_fx: true,
            custody_boundary_explicit: true,
            reversal_supported: true,
        },
        note: Some(
            "Dispatches one governed escrow release over the official Base-first contract stack."
                .to_owned(),
        ),
    };
    set_capability(&mut dispatch, Some("settlement-capability".to_owned()));
    dispatch
}

pub fn set_capability(dispatch: &mut Web3SettlementDispatchArtifact, capability: Option<String>) {
    let mut body = dispatch.capital_instruction.body.clone();
    body.query.capability_id = capability;
    dispatch.capital_instruction = sign_instruction(body);
}
