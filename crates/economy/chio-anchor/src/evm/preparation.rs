use alloy_sol_types::SolCall;
use chio_core::crypto::RoleKeyResolver;
use chio_core::receipt::checkpoint::KernelCheckpoint;
use chio_core::web3::anchors::Web3OperatorPins;
use chio_core::web3::identity::{
    verify_web3_identity_binding, SignedWeb3IdentityBinding, Web3KeyBindingPurpose,
};
use chio_kernel_core::evidence_verify::{validate_checkpoint, SignatureVerifiedCheckpoint};
use chio_web3_bindings::IChioAnchorRegistry;

use crate::AnchorError;

use super::hashing::{anchor_id, format_b256, hash_to_b256, key_id_to_b256};
use super::types::{EvmAnchorTarget, PreparedEvmRootPublication};
use super::validation::parse_validated_evm_anchor_target;

/// Check every configured key id before any signature, then verify the
/// checkpoint under the pinned Checkpoint key and the binding under the
/// pinned Subject key. The target's operator must be the pinned Subject.
pub(super) fn verify_operator_inputs<'a>(
    target: &EvmAnchorTarget,
    checkpoint: &'a KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
) -> Result<SignatureVerifiedCheckpoint<'a>, AnchorError> {
    parse_validated_evm_anchor_target(target)?;
    if target.operator_key_id != expected_operator.subject {
        return Err(AnchorError::SignerUntrusted(
            target.operator_key_id.to_hex(),
        ));
    }
    if binding.certificate.chio_key != expected_operator.subject {
        return Err(AnchorError::SignerUntrusted(
            binding.certificate.chio_key.to_hex(),
        ));
    }
    let checkpoint_signer = checkpoint.body.kernel_key.id();
    if checkpoint_signer != expected_operator.checkpoint {
        return Err(AnchorError::SignerUntrusted(checkpoint_signer.to_hex()));
    }
    if !binding
        .certificate
        .purpose
        .contains(&Web3KeyBindingPurpose::Anchor)
    {
        return Err(AnchorError::InvalidBinding(
            "binding certificate does not include anchor purpose".to_string(),
        ));
    }
    if !binding
        .certificate
        .chain_scope
        .iter()
        .any(|chain| chain == &target.chain_id)
    {
        return Err(AnchorError::InvalidBinding(format!(
            "binding certificate does not cover {}",
            target.chain_id
        )));
    }
    let verified = validate_checkpoint(checkpoint, keys)
        .map_err(|error| AnchorError::Verification(error.to_string()))?;
    verify_web3_identity_binding(binding, &expected_operator.subject, keys)
        .map_err(|error| AnchorError::InvalidBinding(error.to_string()))?;
    Ok(verified)
}

/// Prepare the permissionless `anchor` call for a checkpoint signed by the
/// pinned Checkpoint key. The sender only pays; the anchor id binds the
/// operator key id, sequence, root and tree size.
pub fn prepare_root_publication(
    target: &EvmAnchorTarget,
    checkpoint: &KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
) -> Result<PreparedEvmRootPublication, AnchorError> {
    let verified = verify_operator_inputs(target, checkpoint, binding, expected_operator, keys)?;
    let body = &verified.checkpoint().body;
    let tree_size = u64::try_from(body.tree_size).map_err(|_| {
        AnchorError::InvalidInput("checkpoint tree_size does not fit u64".to_string())
    })?;
    let call = IChioAnchorRegistry::anchorCall {
        operatorKeyId: key_id_to_b256(&expected_operator.subject),
        checkpointSeq: body.checkpoint_seq,
        merkleRoot: hash_to_b256(&body.merkle_root),
        treeSize: tree_size,
    };

    Ok(PreparedEvmRootPublication {
        chain_id: target.chain_id.clone(),
        rpc_url: target.rpc_url.clone(),
        contract_address: target.contract_address.clone(),
        publisher_address: target.publisher_address.clone(),
        checkpoint_seq: body.checkpoint_seq,
        batch_start_seq: body.batch_start_seq,
        batch_end_seq: body.batch_end_seq,
        tree_size,
        merkle_root: body.merkle_root,
        operator_key_id: expected_operator.subject,
        anchor_id: format_b256(anchor_id(
            &expected_operator.subject,
            body.checkpoint_seq,
            &body.merkle_root,
            tree_size,
        )),
        call_data: format!("0x{}", hex::encode(call.abi_encode())),
    })
}
