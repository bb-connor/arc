//! A signed settlement dispatch with independently selected operator and
//! issuer keys, and the authorities its execution receipts are checked against.

use super::*;
use chio_core::credit::TrustedCapitalAuthority;
use chio_core::crypto::RoleKeyResolver;
use chio_core::merkle::{leaf_hash, MerkleTree};
use chio_core::receipt::{receipt_body_ref, signing::CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY};
use chio_core::web3::anchors::{
    checkpoint_statement_body, verify_anchor_inclusion_proof, AnchorInclusionProof,
    Web3ChainAnchorRecord, Web3CheckpointStatement, Web3OperatorPins, Web3ReceiptInclusion,
    CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA, CHIO_CHECKPOINT_STATEMENT_SCHEMA,
};
use chio_core::web3::settlement::settlement_anchor_receipt_content_hash_parts;
use chio_core::Web3ContractError;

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

fn anchor_keys() -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, operator_keypair().public_key()),
        (AuthorityRole::Receipt, receipt_keypair().public_key()),
        (AuthorityRole::Checkpoint, checkpoint_keypair().public_key()),
    ])
    .test_expect("disjoint operator roles")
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
            keys: DisjointRoleKeys::from_pins([
                (
                    AuthorityRole::Capability,
                    instruction_keypair().public_key(),
                ),
                (
                    AuthorityRole::TrustServiceAttestation,
                    bond_keypair().public_key(),
                ),
                (AuthorityRole::Subject, operator_keypair().public_key()),
                (AuthorityRole::Receipt, receipt_keypair().public_key()),
                (AuthorityRole::Checkpoint, checkpoint_keypair().public_key()),
            ])
            .test_expect("distinct receipt trust roles"),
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
        settlement_path: Web3SettlementPath::ReleaseAuthorization,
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

/// Execution identifiers committed in the anchored receipt's content hash.
pub(crate) struct AnchorContent<'a> {
    pub(crate) execution_receipt_id: &'a str,
    pub(crate) settlement_reference: &'a str,
}

const SAMPLE_CONTENT: AnchorContent<'static> = AnchorContent {
    execution_receipt_id: "receipt-web3-1",
    settlement_reference: "settlement-web3-1",
};

fn anchor_proof(batched: bool, content: &AnchorContent<'_>) -> AnchorInclusionProof {
    let config = sample_config();
    let dispatch = sample_dispatch();
    let governed = dispatch
        .capital_instruction
        .body
        .governed_receipt_id
        .as_deref()
        .test_expect("verified instruction names its governed receipt");
    let content_hash = settlement_anchor_receipt_content_hash_parts(
        content.execution_receipt_id,
        content.settlement_reference,
        &dispatch.dispatch_id,
        governed,
    )
    .test_expect("settlement content commitment");
    // ChioReceipt::sign binds the supplied ID as the signed nonce.
    let receipt = signed_receipt(
        &receipt_keypair(),
        "cap-evm-anchor",
        governed,
        dispatch.settlement_amount.units,
        &dispatch.beneficiary_address,
        content_hash,
    );
    let pins = operator_pins();
    let keys = anchor_keys();
    assert!(config.kernel_authority.trusts(&pins.receipt));

    // The checkpoint tree covers full signed envelopes. The EVM proof leaf
    // separately commits to the primary receipt body.
    let mut leaves = vec![canonical_json_bytes(&receipt).test_expect("signed receipt")];
    if batched {
        let peer = sample_receipt(
            &receipt_keypair(),
            "cap-evm-peer",
            "receipt-evm-peer",
            20,
            &dispatch.beneficiary_address,
        );
        let enrolled = keys
            .resolve(AuthorityRole::Receipt, &pins.receipt)
            .test_expect("enrolled Receipt key");
        assert!(peer
            .verify_signature(&enrolled)
            .test_expect("peer receipt verifies"));
        assert_ne!(peer.id, receipt.id);
        leaves.push(canonical_json_bytes(&peer).test_expect("signed peer receipt"));
    }
    let tree = MerkleTree::from_leaves(&leaves).test_expect("signed receipt tree");
    let merkle_root = tree.root();
    let checkpoint_seq = 1_042;
    let tree_size = u64::try_from(tree.leaf_count()).test_expect("small fixture batch");
    let batch_start_seq = 104_101;
    let mut statement = Web3CheckpointStatement {
        schema: CHIO_CHECKPOINT_STATEMENT_SCHEMA.to_owned(),
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq: batch_start_seq + tree_size - 1,
        tree_size,
        merkle_root,
        issued_at: receipt.timestamp + 1,
        previous_checkpoint_sha256: None,
        chain_root: None,
        signer: pins.checkpoint,
        // Excluded by checkpoint_statement_body and replaced before use.
        signature: receipt.signature.clone(),
    };
    let enrolled = keys
        .resolve(AuthorityRole::Checkpoint, &pins.checkpoint)
        .test_expect("enrolled Checkpoint key");
    let (outcome, _) = sign_wrapped_for_identity(
        &role_signer(AuthorityRole::Checkpoint, checkpoint_keypair()),
        &enrolled,
        CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &checkpoint_statement_body(&statement),
    )
    .test_expect("checkpoint wrapper");
    statement.signature = outcome.signature;
    let proof = AnchorInclusionProof {
        schema: CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA.to_owned(),
        receipt,
        receipt_inclusion: Web3ReceiptInclusion {
            checkpoint_seq,
            merkle_root,
            proof: tree
                .inclusion_proof(0)
                .test_expect("primary receipt inclusion"),
        },
        checkpoint_statement: statement,
        key_binding_certificate: sample_binding_for_config(&config),
        chain_anchor: Some(Web3ChainAnchorRecord {
            chain_id: config.chain_id,
            contract_address: config.anchor_registry_contract,
            operator_address: config.operator_address,
            tx_hash: format_b256(B256::from([0xab; 32])),
            block_number: 21_000_001,
            block_hash: format_b256(B256::from([0xbc; 32])),
            operator_key_id: pins.subject,
            operator_epoch: 1,
            anchored_merkle_root: merkle_root,
            anchored_checkpoint_seq: checkpoint_seq,
        }),
        bitcoin_anchor: None,
        super_root_inclusion: None,
    };
    verify_anchor_inclusion_proof(&proof, &pins, &keys)
        .test_expect("binding, receipt, checkpoint and signed leaf verify together");
    proof
}

/// A single-receipt anchor proof for the sample dispatch and the given
/// execution identifiers.
pub(crate) fn anchor_proof_for(content: &AnchorContent<'_>) -> AnchorInclusionProof {
    anchor_proof(false, content)
}

fn sample_primary_proof() -> AnchorInclusionProof {
    anchor_proof(false, &SAMPLE_CONTENT)
}

fn batched_primary_proof() -> AnchorInclusionProof {
    anchor_proof(true, &SAMPLE_CONTENT)
}

fn verify_proof(proof: &AnchorInclusionProof) -> Result<(), Web3ContractError> {
    verify_anchor_inclusion_proof(proof, &operator_pins(), &anchor_keys())
}

#[test]
fn anchor_requires_the_original_signed_receipt_even_when_body_refs_match() {
    let mut batch = batched_primary_proof();
    let single = sample_primary_proof();
    assert_eq!(batch.receipt_inclusion.proof.tree_size, 2);
    assert_eq!(single.receipt_inclusion.proof.tree_size, 1);
    assert_eq!(
        receipt_body_ref(&batch.receipt).test_expect("batched body ref"),
        receipt_body_ref(&single.receipt).test_expect("single body ref"),
    );
    assert_ne!(batch.receipt.signature, single.receipt.signature);
    batch.receipt = single.receipt;
    assert_eq!(
        verify_proof(&batch),
        Err(Web3ContractError::InvalidProof(
            "receipt inclusion Merkle proof verification failed".to_owned()
        ))
    );
}

#[test]
fn anchor_rejects_swapped_role_pins_and_a_checkpoint_for_another_root() {
    let mut proof = sample_primary_proof();
    let pins = operator_pins();
    let swapped = Web3OperatorPins {
        subject: pins.checkpoint,
        checkpoint: pins.subject,
        ..pins
    };
    assert_eq!(
        verify_anchor_inclusion_proof(&proof, &swapped, &anchor_keys()),
        Err(Web3ContractError::SignerKeyMismatch)
    );
    proof.checkpoint_statement.signature = batched_primary_proof().checkpoint_statement.signature;
    assert_eq!(
        verify_proof(&proof),
        Err(Web3ContractError::ProofSignatureInvalid(
            "checkpoint statement signature verification failed".to_owned()
        ))
    );
}

#[test]
fn anchor_commits_the_governed_nonce_and_settlement_content_in_the_signed_leaf() {
    let proof = sample_primary_proof();
    let dispatch = sample_dispatch();
    let content = SAMPLE_CONTENT;
    let expected = dispatch
        .capital_instruction
        .body
        .governed_receipt_id
        .as_deref()
        .test_expect("instruction receipt");
    let receipt = &proof.receipt;
    let nonce = receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY))
        .and_then(Value::as_str);
    assert_eq!(nonce, Some(expected));
    assert_eq!(
        receipt.content_hash,
        settlement_anchor_receipt_content_hash_parts(
            content.execution_receipt_id,
            content.settlement_reference,
            &dispatch.dispatch_id,
            expected,
        )
        .test_expect("execution commitment")
    );
    let signed = canonical_json_bytes(receipt).test_expect("receipt");
    let body = canonical_json_bytes(&receipt.body()).test_expect("receipt body");
    assert_eq!(proof.receipt_inclusion.merkle_root, leaf_hash(&signed));
    assert_ne!(proof.receipt_inclusion.merkle_root, leaf_hash(&body));
}
