use super::*;

/// The anchor publisher's kernel key, which signs the anchored receipt and
/// the checkpoint statement that commits it.
const ANCHOR_KERNEL_SEED: u8 = 7;

pub(super) fn enforcement_anchor_proof(
    enforcement: &SignedFindingChallengeEnforcement,
) -> Result<AnchorInclusionProof, AnyError> {
    let mut proof = anchor_proof()?;
    let kernel = key_id(ANCHOR_KERNEL_SEED);
    let mut receipt_body = proof.receipt.body();
    receipt_body.tool_server = chio_settle::FINDING_ENFORCEMENT_ANCHOR_TOOL_SERVER.to_string();
    receipt_body.tool_name = chio_settle::FINDING_ENFORCEMENT_ANCHOR_TOOL_NAME.to_string();
    receipt_body.action = ToolCallAction::from_parameters(
        chio_settle::finding_enforcement_anchor_parameters_for_artifact(enforcement)?,
    )?;
    receipt_body.decision = Some(Decision::Allow);
    receipt_body.signer = kernel;
    proof.receipt = ChioReceipt::sign(
        receipt_body,
        &role_signer(ANCHOR_KERNEL_SEED, AuthorityRole::Receipt),
    )?;

    let receipt_bytes = canonical_json_bytes(&proof.receipt.body())?;
    let tree = MerkleTree::from_leaves(&[receipt_bytes.as_slice()])?;
    let merkle_root = tree.root();
    proof.receipt_inclusion.merkle_root = merkle_root;
    proof.receipt_inclusion.proof = tree.inclusion_proof(0)?;
    proof.checkpoint_statement.tree_size = tree.leaf_count() as u64;
    proof.checkpoint_statement.merkle_root = merkle_root;
    proof.checkpoint_statement.signer = kernel;
    if let Some(chain_anchor) = proof.chain_anchor.as_mut() {
        chain_anchor.anchored_merkle_root = merkle_root;
    }
    let (outcome, _) = chio_core::crypto::sign_wrapped_for_identity(
        &role_signer(ANCHOR_KERNEL_SEED, AuthorityRole::Checkpoint),
        &public_key(ANCHOR_KERNEL_SEED),
        chio_core::web3::anchors::CHIO_CHECKPOINT_STATEMENT_SCHEMA,
        &chio_core::web3::anchors::checkpoint_statement_body(&proof.checkpoint_statement),
    )?;
    proof.checkpoint_statement.signature = outcome.signature;
    Ok(proof)
}
