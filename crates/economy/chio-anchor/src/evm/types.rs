use alloy_primitives::Address;
use chio_core::crypto::KeyId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AnchorError;

/// One configured anchor registry. `operator_key_id` is the operator's
/// Subject key id from the caller's configuration; `publisher_address` only
/// sends and pays for the permissionless `anchor` transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmAnchorTarget {
    pub chain_id: String,
    pub rpc_url: String,
    pub contract_address: String,
    pub operator_key_id: KeyId,
    pub publisher_address: String,
}

impl EvmAnchorTarget {
    pub fn validate(&self) -> Result<(), AnchorError> {
        super::parse_validated_evm_anchor_target(self).map(|_| ())
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ValidatedEvmAnchorTarget {
    pub(crate) chain_id: u64,
    pub(crate) contract: Address,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedEvmRootPublication {
    pub chain_id: String,
    pub rpc_url: String,
    pub contract_address: String,
    pub publisher_address: String,
    pub checkpoint_seq: u64,
    pub batch_start_seq: u64,
    pub batch_end_seq: u64,
    pub tree_size: u64,
    pub merkle_root: chio_core::hashing::Hash,
    pub operator_key_id: KeyId,
    pub anchor_id: String,
    pub call_data: String,
}

/// A confirmed anchor. `anchored_at` is the registry's stored time, read at
/// a finalized block. `newly_anchored` is true when this transaction stored
/// it and false when an earlier transaction already had.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmPublicationReceipt {
    pub tx_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub finalized_block_number: u64,
    pub operator_key_id: KeyId,
    pub anchor_id: String,
    pub anchored_at: u64,
    pub newly_anchored: bool,
}

/// Registry state for one checkpoint at the latest finalized block.
/// `anchored_at` is zero when the checkpoint has not been anchored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmPublicationGuard {
    pub chain_id: String,
    pub operator_key_id: KeyId,
    pub publisher_address: String,
    pub checkpoint_seq: u64,
    pub anchor_id: String,
    pub finalized_block_number: u64,
    pub anchored_at: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcEnvelope {
    #[serde(rename = "jsonrpc")]
    _jsonrpc: String,
    #[serde(rename = "id")]
    _id: u64,
    pub(super) result: Option<Value>,
    pub(super) error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcError {
    pub(super) code: i64,
    pub(super) message: String,
}
