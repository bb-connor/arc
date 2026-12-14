//! A signed settlement dispatch with independently selected operator and
//! issuer keys, and the authorities its execution receipts are checked against.

use super::*;
use chio_core::credit::TrustedCapitalAuthority;
use chio_core::web3::anchors::Web3OperatorPins;

fn checkpoint_keypair() -> Keypair {
    Keypair::from_seed(&[19; 32])
}

fn operator_pins() -> Web3OperatorPins {
    Web3OperatorPins {
        subject: operator_keypair().public_key().id(),
        receipt: receipt_keypair().public_key().id(),
        checkpoint: checkpoint_keypair().public_key().id(),
    }
}

/// Operator pins, enrolled role keys and capital authority owned together so
/// a test can lend them to [`SettlementReceiptTrust`].
pub(crate) struct ReceiptTrustFixture {
    pins: Web3OperatorPins,
    keys: DisjointRoleKeys,
    capital: TrustedCapitalAuthority,
}

impl ReceiptTrustFixture {
    pub(crate) fn new() -> Self {
        Self {
            pins: operator_pins(),
            keys: issuer_keys(),
            capital: capital_authority(),
        }
    }

    pub(crate) fn trust(&self) -> SettlementReceiptTrust<'_> {
        SettlementReceiptTrust {
            operator: &self.pins,
            keys: &self.keys,
            capital: &self.capital,
        }
    }
}

pub(super) fn operator_key_hash() -> String {
    // The retained EVM field contains the raw Subject KeyId.
    format!("0x{}", operator_keypair().public_key().id().to_hex())
}

pub(crate) fn sample_dispatch() -> Web3SettlementDispatchArtifact {
    let config = sample_config();
    let beneficiary = "0x1000000000000000000000000000000000000002";
    let instruction = sample_capital_instruction(&config, beneficiary, "cei-evm-anchor", 150);
    let keys = issuer_keys();
    let authority = capital_authority();
    let verified = ensure_instruction_ready(&config, &instruction, beneficiary, &keys, &authority)
        .test_expect("configured capital issuer and independent principal signatures");
    let dispatch = Web3SettlementDispatchArtifact {
        schema: CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA.to_owned(),
        dispatch_id: "dispatch-evm-anchor".to_owned(),
        issued_at: verified.body().issued_at,
        trust_profile_id: "chio.unit".to_owned(),
        contract_package_id: "chio.contracts.unit".to_owned(),
        chain_id: config.chain_id,
        capital_instruction: instruction,
        bond: None,
        settlement_path: Web3SettlementPath::MerkleProof,
        settlement_amount: verified
            .body()
            .amount
            .clone()
            .test_expect("transfer amount"),
        escrow_id: format_b256(B256::from([0xaa; 32])),
        escrow_contract: config.escrow_contract,
        bond_vault_contract: config.bond_vault_contract,
        settlement_token_address: config.settlement_token_address,
        beneficiary_address: beneficiary.to_owned(),
        operator_key_hash: operator_key_hash(),
        support_boundary: Web3SettlementSupportBoundary {
            real_dispatch_supported: true,
            anchor_proof_required: true,
            oracle_evidence_required_for_fx: false,
            custody_boundary_explicit: true,
            reversal_supported: true,
        },
        note: None,
    };
    validate_web3_settlement_dispatch(&dispatch, &keys, &authority)
        .test_expect("valid transfer dispatch");
    dispatch
}
