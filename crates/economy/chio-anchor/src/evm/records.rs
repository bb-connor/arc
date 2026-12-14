use chio_core::receipt::checkpoint::KernelCheckpoint;
use chio_core::web3::anchors::Web3ChainAnchorRecord;
use chio_core::web3::identity::SignedWeb3IdentityBinding;

use super::types::{EvmAnchorTarget, EvmPublicationReceipt};

/// Record a confirmed anchor. `operator_epoch` comes from the operator's
/// configuration: the anchor registry stores no epoch.
pub fn build_chain_anchor_record(
    target: &EvmAnchorTarget,
    checkpoint: &KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    confirmed: &EvmPublicationReceipt,
    operator_epoch: u64,
) -> Web3ChainAnchorRecord {
    Web3ChainAnchorRecord {
        chain_id: target.chain_id.clone(),
        contract_address: target.contract_address.clone(),
        operator_address: binding.certificate.settlement_address.clone(),
        tx_hash: confirmed.tx_hash.clone(),
        block_number: confirmed.block_number,
        block_hash: confirmed.block_hash.clone(),
        operator_key_id: confirmed.operator_key_id,
        operator_epoch,
        anchored_merkle_root: checkpoint.body.merkle_root,
        anchored_checkpoint_seq: checkpoint.body.checkpoint_seq,
    }
}
