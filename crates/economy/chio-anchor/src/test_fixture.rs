//! Test operator for the unit tests: independent Subject, Receipt and
//! Checkpoint keys, the host's pins for them, and a proof built and verified
//! through the crate's own builder. No artifact supplies its own pins.

use std::sync::{Arc, OnceLock};

use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::{sign_wrapped, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_core::merkle::MerkleTree;
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::checkpoint::{KernelCheckpoint, ReceiptInclusionProof};
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::web3::anchors::{
    checkpoint_statement_body, AnchorInclusionProof, Web3ChainAnchorRecord,
    Web3CheckpointStatement, Web3OperatorPins,
};
use chio_core::web3::identity::{
    SignedWeb3IdentityBinding, Web3IdentityBindingCertificate, Web3KeyBindingPurpose,
    CHIO_KEY_BINDING_CERTIFICATE_SCHEMA,
};
use chio_kernel_core::evidence_verify::{
    build_checkpoint_with_previous_at, build_inclusion_proof, CheckpointSigner,
    CheckpointSigningContext,
};
use chio_security_types::clock::UnixMillis;
use chio_test_support::prelude::*;

pub(crate) const CHECKPOINT_SEQ: u64 = 1_042;
pub(crate) const RECEIPT_SEQ: u64 = 104_101;
pub(crate) const ISSUED_AT: u64 = 1_743_292_800;
pub(crate) const OPERATOR_ADDRESS: &str = "0x1111111111111111111111111111111111111111";
pub(crate) const CONTRACT_ADDRESS: &str = "0x1000000000000000000000000000000000000001";

pub(crate) fn subject_keypair() -> Keypair {
    Keypair::from_seed(&[7; 32])
}

pub(crate) fn receipt_keypair() -> Keypair {
    Keypair::from_seed(&[17; 32])
}

pub(crate) fn checkpoint_keypair() -> Keypair {
    Keypair::from_seed(&[19; 32])
}

pub(crate) fn role_signer(role: AuthorityRole, keypair: Keypair) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair))
}

/// Host policy: the operator's three role key ids.
pub(crate) fn operator_pins() -> Web3OperatorPins {
    Web3OperatorPins {
        subject: subject_keypair().public_key().id(),
        receipt: receipt_keypair().public_key().id(),
        checkpoint: checkpoint_keypair().public_key().id(),
    }
}

/// Host policy: the keys enrolled for each role.
pub(crate) fn fixture_keys() -> DisjointRoleKeys {
    DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, subject_keypair().public_key()),
        (AuthorityRole::Receipt, receipt_keypair().public_key()),
        (AuthorityRole::Checkpoint, checkpoint_keypair().public_key()),
    ])
    .test_unwrap()
}

pub(crate) fn sign_receipt(keypair: Keypair, id: &str) -> ChioReceipt {
    let body = ChioReceiptBody {
        id: id.to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-anchor-1".to_string(),
        tool_server: "chio-settle".to_string(),
        tool_name: "release_escrow".to_string(),
        action: ToolCallAction::from_parameters(serde_json::json!({
            "to": "0x2222222222222222222222222222222222222222",
            "amount": 150,
            "currency": "USDC"
        }))
        .test_unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: chio_core::crypto::sha256_hex(br#"{"released":true}"#),
        policy_hash: chio_core::crypto::sha256_hex(b"policy-anchor"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    };
    ChioReceipt::sign(body, &role_signer(AuthorityRole::Receipt, keypair)).test_unwrap()
}

/// One signed receipt for the whole test run. ML-DSA signing is hedged, so
/// re-signing would change the receipt leaf and with it every root.
pub(crate) fn sample_receipt() -> ChioReceipt {
    static RECEIPT: OnceLock<ChioReceipt> = OnceLock::new();
    RECEIPT
        .get_or_init(|| sign_receipt(receipt_keypair(), "rcpt-anchor-1"))
        .clone()
}

/// A detached kernel checkpoint over `leaves`, signed by `keypair` as
/// Checkpoint.
pub(crate) fn signed_checkpoint(
    checkpoint_seq: u64,
    batch_start_seq: u64,
    batch_end_seq: u64,
    leaves: &[Vec<u8>],
    keypair: Keypair,
) -> KernelCheckpoint {
    let signer = role_signer(AuthorityRole::Checkpoint, keypair);
    build_checkpoint_with_previous_at(
        checkpoint_seq,
        batch_start_seq,
        batch_end_seq,
        leaves,
        CheckpointSigningContext {
            signer: CheckpointSigner::new(&signer).test_unwrap(),
            issued_at: UnixMillis::new(ISSUED_AT * 1_000),
        },
        None,
        &[],
    )
    .test_unwrap()
}

/// Kernel checkpoint over one receipt, signed by `keypair` as Checkpoint.
pub(crate) fn checkpoint_for(receipt: &ChioReceipt, keypair: Keypair) -> KernelCheckpoint {
    let leaf = canonical_json_bytes(receipt).test_unwrap();
    signed_checkpoint(
        CHECKPOINT_SEQ,
        RECEIPT_SEQ,
        RECEIPT_SEQ,
        std::slice::from_ref(&leaf),
        keypair,
    )
}

pub(crate) fn inclusion_for(receipt: &ChioReceipt) -> ReceiptInclusionProof {
    let leaf = canonical_json_bytes(receipt).test_unwrap();
    let tree = MerkleTree::from_leaves(std::slice::from_ref(&leaf)).test_unwrap();
    build_inclusion_proof(&tree, 0, CHECKPOINT_SEQ, RECEIPT_SEQ).test_unwrap()
}

/// The Web3 projection of `checkpoint`, signed by `keypair` as Checkpoint.
pub(crate) fn statement_for(
    checkpoint: &KernelCheckpoint,
    keypair: Keypair,
) -> Web3CheckpointStatement {
    let body = &checkpoint.body;
    let mut statement = Web3CheckpointStatement {
        schema: body.schema.clone(),
        checkpoint_seq: body.checkpoint_seq,
        batch_start_seq: body.batch_start_seq,
        batch_end_seq: body.batch_end_seq,
        tree_size: u64::try_from(body.tree_size).test_unwrap(),
        merkle_root: body.merkle_root,
        issued_at: body.issued_at,
        previous_checkpoint_sha256: body.previous_checkpoint_sha256.clone(),
        chain_root: body.chain_root,
        signer: keypair.public_key().id(),
        // Excluded from the signed projection and replaced below.
        signature: checkpoint.signature.clone(),
    };
    let signer = role_signer(AuthorityRole::Checkpoint, keypair);
    let (outcome, _) = sign_wrapped(
        &signer,
        chio_core::web3::anchors::CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &checkpoint_statement_body(&statement),
    )
    .test_unwrap();
    statement.signature = outcome.signature;
    statement
}

pub(crate) fn binding_certificate(keypair: &Keypair) -> Web3IdentityBindingCertificate {
    let key_id = keypair.public_key().id();
    Web3IdentityBindingCertificate {
        schema: CHIO_KEY_BINDING_CERTIFICATE_SCHEMA.to_string(),
        chio_identity: format!("did:chio:{key_id}"),
        chio_key: key_id,
        chain_scope: vec!["eip155:8453".to_string(), "eip155:42161".to_string()],
        purpose: vec![Web3KeyBindingPurpose::Anchor, Web3KeyBindingPurpose::Settle],
        settlement_address: OPERATOR_ADDRESS.to_string(),
        issued_at: ISSUED_AT,
        expires_at: 1_774_828_800,
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
    }
}

/// Sign `certificate` with `keypair` as Subject.
pub(crate) fn sign_binding(
    certificate: Web3IdentityBindingCertificate,
    keypair: Keypair,
) -> SignedWeb3IdentityBinding {
    let signer = role_signer(AuthorityRole::Subject, keypair);
    let (outcome, _) =
        sign_wrapped(&signer, CHIO_KEY_BINDING_CERTIFICATE_SCHEMA, &certificate).test_unwrap();
    SignedWeb3IdentityBinding {
        certificate,
        signature: outcome.signature,
    }
}

pub(crate) fn sample_binding() -> SignedWeb3IdentityBinding {
    let keypair = subject_keypair();
    sign_binding(binding_certificate(&keypair), keypair)
}

pub(crate) fn sample_checkpoint() -> KernelCheckpoint {
    checkpoint_for(&sample_receipt(), checkpoint_keypair())
}

pub(crate) fn chain_anchor_for(
    statement: &Web3CheckpointStatement,
    operator_key_id: chio_core::crypto::KeyId,
) -> Web3ChainAnchorRecord {
    Web3ChainAnchorRecord {
        chain_id: "eip155:8453".to_string(),
        contract_address: CONTRACT_ADDRESS.to_string(),
        operator_address: OPERATOR_ADDRESS.to_string(),
        tx_hash: format!("0x{}", "aa".repeat(32)),
        block_number: 12_345_678,
        block_hash: format!("0x{}", "bb".repeat(32)),
        operator_key_id,
        operator_epoch: 1,
        anchored_merkle_root: statement.merkle_root,
        anchored_checkpoint_seq: statement.checkpoint_seq,
    }
}

/// A complete, self-consistent proof made by the three given role keys,
/// with the pins and resolver that accept it.
pub(crate) fn proof_signed_by(
    subject: Keypair,
    receipt_key: Keypair,
    checkpoint_key: Keypair,
) -> (AnchorInclusionProof, Web3OperatorPins, DisjointRoleKeys) {
    let receipt = sign_receipt(receipt_key.clone(), "rcpt-anchor-1");
    proof_for_receipt(receipt, subject, receipt_key, checkpoint_key)
}

fn proof_for_receipt(
    receipt: ChioReceipt,
    subject: Keypair,
    receipt_key: Keypair,
    checkpoint_key: Keypair,
) -> (AnchorInclusionProof, Web3OperatorPins, DisjointRoleKeys) {
    let pins = Web3OperatorPins {
        subject: subject.public_key().id(),
        receipt: receipt_key.public_key().id(),
        checkpoint: checkpoint_key.public_key().id(),
    };
    let keys = DisjointRoleKeys::from_pins([
        (AuthorityRole::Subject, subject.public_key()),
        (AuthorityRole::Receipt, receipt_key.public_key()),
        (AuthorityRole::Checkpoint, checkpoint_key.public_key()),
    ])
    .test_unwrap();
    let checkpoint = checkpoint_for(&receipt, checkpoint_key.clone());
    let statement = statement_for(&checkpoint, checkpoint_key);
    let chain_anchor = chain_anchor_for(&statement, pins.subject);
    let binding = sign_binding(binding_certificate(&subject), subject);
    let proof = crate::build_anchor_inclusion_proof(
        receipt.clone(),
        &inclusion_for(&receipt),
        statement,
        Some(chain_anchor),
        binding,
        &pins,
        &keys,
    )
    .test_unwrap();
    (proof, pins, keys)
}

/// A complete proof for the fixture operator over `receipt`.
pub(crate) fn primary_proof_for_receipt(receipt: ChioReceipt) -> AnchorInclusionProof {
    proof_for_receipt(
        receipt,
        subject_keypair(),
        receipt_keypair(),
        checkpoint_keypair(),
    )
    .0
}

/// A complete proof for the fixture operator over [`sample_receipt`], built
/// and verified by `build_anchor_inclusion_proof` under the host pins.
pub(crate) fn sample_primary_proof() -> AnchorInclusionProof {
    static PROOF: OnceLock<AnchorInclusionProof> = OnceLock::new();
    PROOF
        .get_or_init(|| {
            proof_for_receipt(
                sample_receipt(),
                subject_keypair(),
                receipt_keypair(),
                checkpoint_keypair(),
            )
            .0
        })
        .clone()
}
