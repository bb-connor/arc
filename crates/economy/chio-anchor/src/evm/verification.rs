use chio_core::crypto::RoleKeyResolver;
use chio_core::web3::anchors::{
    verify_anchor_inclusion_proof, AnchorInclusionProof, Web3OperatorPins,
};
use chio_egress_contract::HttpEgressContract;

use crate::AnchorError;

use super::publication::{ensure_target_chain, read_finalized_anchor, AnchorTuple};
use super::types::EvmAnchorTarget;
use super::validation::parse_validated_evm_anchor_target;

/// Verify an anchor inclusion proof under the caller's pinned operator roles
/// and return the registry time at which its checkpoint was anchored, read at
/// a canonical finalized block. Receipt inclusion is verified locally; the
/// chain supplies only the time. A checkpoint that is not anchored is refused.
pub async fn verify_inclusion_onchain(
    target: &EvmAnchorTarget,
    proof: &AnchorInclusionProof,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
    egress_contract: &HttpEgressContract,
) -> Result<u64, AnchorError> {
    parse_validated_evm_anchor_target(target)?;
    if target.operator_key_id != expected_operator.subject {
        return Err(AnchorError::SignerUntrusted(
            target.operator_key_id.to_hex(),
        ));
    }
    verify_anchor_inclusion_proof(proof, expected_operator, keys)?;
    if let Some(record) = proof.chain_anchor.as_ref() {
        if record.chain_id != target.chain_id
            || !record
                .contract_address
                .eq_ignore_ascii_case(&target.contract_address)
        {
            return Err(AnchorError::Verification(
                "proof chain anchor names a different chain or contract than the target"
                    .to_string(),
            ));
        }
    }
    let statement = &proof.checkpoint_statement;
    let tuple = AnchorTuple {
        operator_key_id: expected_operator.subject,
        checkpoint_seq: statement.checkpoint_seq,
        merkle_root: statement.merkle_root,
        tree_size: statement.tree_size,
    };
    ensure_target_chain(target, egress_contract).await?;
    let finalized = read_finalized_anchor(target, egress_contract, tuple.id()).await?;
    if finalized.anchored_at == 0 {
        return Err(AnchorError::Verification(format!(
            "checkpoint {} is not anchored on {} at finalized block {}",
            statement.checkpoint_seq, target.chain_id, finalized.block_number
        )));
    }
    Ok(finalized.anchored_at)
}
