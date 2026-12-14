use alloy_primitives::{keccak256, FixedBytes, B256};
use alloy_sol_types::SolValue;
use chio_core::crypto::KeyId;
use chio_core::web3::identity::SignedWeb3IdentityBinding;

use crate::AnchorError;

/// `ChioAnchorRegistry.ANCHOR_TYPEHASH` preimage.
const ANCHOR_TYPEHASH_PREIMAGE: &str =
    "ChioAnchor(bytes32 operatorKeyId,uint64 checkpointSeq,bytes32 merkleRoot,uint64 treeSize)";

/// The operator's `KeyId` bytes as the registry's `operatorKeyId`.
pub fn operator_key_id(binding: &SignedWeb3IdentityBinding) -> B256 {
    key_id_to_b256(&binding.certificate.chio_key)
}

pub fn operator_key_id_hex(binding: &SignedWeb3IdentityBinding) -> String {
    format_b256(operator_key_id(binding))
}

/// The registry's anchor id: `keccak256(abi.encode(ANCHOR_TYPEHASH,
/// operatorKeyId, checkpointSeq, merkleRoot, treeSize))`, computed locally.
pub fn anchor_id(
    operator_key_id: &KeyId,
    checkpoint_seq: u64,
    merkle_root: &chio_core::hashing::Hash,
    tree_size: u64,
) -> B256 {
    let typehash = keccak256(ANCHOR_TYPEHASH_PREIMAGE.as_bytes());
    keccak256(
        (
            typehash,
            key_id_to_b256(operator_key_id),
            checkpoint_seq,
            hash_to_b256(merkle_root),
            tree_size,
        )
            .abi_encode(),
    )
}

pub(super) fn key_id_to_b256(key_id: &KeyId) -> B256 {
    FixedBytes::from(*key_id.as_bytes())
}

pub(super) fn hash_to_b256(hash: &chio_core::hashing::Hash) -> B256 {
    FixedBytes::from(*hash.as_bytes())
}

pub(super) fn format_b256(value: B256) -> String {
    format!("0x{}", hex::encode(value.as_slice()))
}

pub(super) fn parse_hex_u64(value: &str) -> Result<u64, AnchorError> {
    u64::from_str_radix(value.trim_start_matches("0x"), 16)
        .map_err(|error| AnchorError::Rpc(error.to_string()))
}
