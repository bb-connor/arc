use alloy_primitives::{keccak256, B256};
use alloy_sol_types::SolCall;
use chio_core::crypto::{KeyId, RoleKeyResolver};
use chio_core::receipt::checkpoint::KernelCheckpoint;
use chio_core::web3::anchors::Web3OperatorPins;
use chio_core::web3::identity::SignedWeb3IdentityBinding;
use chio_egress_contract::HttpEgressContract;
use chio_web3_bindings::IChioAnchorRegistry;
use serde_json::{json, Value};

use crate::AnchorError;

use super::hashing::{anchor_id, format_b256, hash_to_b256, key_id_to_b256, parse_hex_u64};
use super::preparation::verify_operator_inputs;
use super::rpc::rpc_call;
use super::types::{EvmAnchorTarget, EvmPublicationGuard, EvmPublicationReceipt};
use super::validation::{parse_nonzero_evm_address, parse_validated_evm_anchor_target};

const ANCHORED_EVENT_SIGNATURE: &str = "Anchored(bytes32,bytes32,uint64,bytes32,uint64,uint64)";

/// The checkpoint fields an anchor id commits to.
pub(super) struct AnchorTuple {
    pub(super) operator_key_id: KeyId,
    pub(super) checkpoint_seq: u64,
    pub(super) merkle_root: chio_core::hashing::Hash,
    pub(super) tree_size: u64,
}

impl AnchorTuple {
    pub(super) fn from_checkpoint(
        operator_key_id: KeyId,
        checkpoint: &KernelCheckpoint,
    ) -> Result<Self, AnchorError> {
        Ok(Self {
            operator_key_id,
            checkpoint_seq: checkpoint.body.checkpoint_seq,
            merkle_root: checkpoint.body.merkle_root,
            tree_size: u64::try_from(checkpoint.body.tree_size).map_err(|_| {
                AnchorError::InvalidInput("checkpoint tree_size does not fit u64".to_string())
            })?,
        })
    }

    pub(super) fn id(&self) -> B256 {
        anchor_id(
            &self.operator_key_id,
            self.checkpoint_seq,
            &self.merkle_root,
            self.tree_size,
        )
    }
}

pub(super) struct FinalizedAnchor {
    pub(super) block_number: u64,
    pub(super) anchored_at: u64,
}

/// Confirm a submitted `anchor` transaction for a checkpoint signed by the
/// pinned Checkpoint key. Checks the chain, the receipt's contract, status
/// and block, then reads `anchoredAt(id)` at a canonical finalized block. A
/// matching `Anchored` event marks a fresh anchor; a successful transaction
/// without one is a repeat of an earlier anchor and keeps the earlier time.
pub async fn confirm_root_publication(
    target: &EvmAnchorTarget,
    checkpoint: &KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
    tx_hash: &str,
    egress_contract: &HttpEgressContract,
) -> Result<EvmPublicationReceipt, AnchorError> {
    let verified = verify_operator_inputs(target, checkpoint, binding, expected_operator, keys)?;
    let tuple = AnchorTuple::from_checkpoint(expected_operator.subject, verified.checkpoint())?;
    let tx_hash_b256 = parse_rpc_b256("transaction hash", tx_hash)?;
    ensure_target_chain(target, egress_contract).await?;
    let receipt = rpc_call(
        &target.rpc_url,
        egress_contract,
        "eth_getTransactionReceipt",
        json!([tx_hash]),
    )
    .await?;
    let block_number = parse_hex_u64(
        receipt
            .get("blockNumber")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("receipt missing blockNumber".to_string()))?,
    )?;
    let block_hash = parse_rpc_b256(
        "receipt blockHash",
        receipt
            .get("blockHash")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("receipt missing blockHash".to_string()))?,
    )?;
    let status = receipt
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("receipt missing status".to_string()))?;
    if status != "0x1" {
        return Err(AnchorError::Rpc(format!(
            "publication transaction {} failed with status {}",
            tx_hash, status
        )));
    }
    let event_anchored_at = find_anchored_event(
        &receipt,
        target,
        &tuple,
        tx_hash_b256,
        block_hash,
        block_number,
    )?;

    let finalized = read_finalized_anchor(target, egress_contract, tuple.id()).await?;
    if finalized.block_number < block_number {
        return Err(AnchorError::Verification(format!(
            "anchor transaction block {block_number} is not finalized (finalized block {})",
            finalized.block_number
        )));
    }
    let canonical_hash = block_hash_at(target, egress_contract, block_number).await?;
    if canonical_hash != block_hash {
        return Err(AnchorError::Verification(
            "anchor transaction block is not on the canonical chain".to_string(),
        ));
    }
    if finalized.anchored_at == 0 {
        return Err(AnchorError::Verification(
            "anchor registry has no finalized anchor for this checkpoint".to_string(),
        ));
    }
    let newly_anchored = match event_anchored_at {
        Some(anchored_at) if anchored_at == finalized.anchored_at => true,
        Some(_) => {
            return Err(AnchorError::Verification(
                "Anchored event time does not match the finalized registry time".to_string(),
            ));
        }
        None => false,
    };

    Ok(EvmPublicationReceipt {
        tx_hash: format_b256(tx_hash_b256),
        block_number,
        block_hash: format_b256(block_hash),
        finalized_block_number: finalized.block_number,
        operator_key_id: tuple.operator_key_id,
        anchor_id: format_b256(tuple.id()),
        anchored_at: finalized.anchored_at,
        newly_anchored,
    })
}

/// Require the RPC endpoint to serve the target's chain.
pub(super) async fn ensure_target_chain(
    target: &EvmAnchorTarget,
    egress_contract: &HttpEgressContract,
) -> Result<(), AnchorError> {
    let validated = parse_validated_evm_anchor_target(target)?;
    let response = rpc_call(&target.rpc_url, egress_contract, "eth_chainId", json!([])).await?;
    let served = parse_hex_u64(
        response
            .as_str()
            .ok_or_else(|| AnchorError::Rpc("eth_chainId did not return a string".to_string()))?,
    )?;
    if served != validated.chain_id {
        return Err(AnchorError::Verification(format!(
            "RPC endpoint serves chain {served}, not {}",
            target.chain_id
        )));
    }
    Ok(())
}

/// Read `anchoredAt(id)` at the latest finalized block, pinned by hash and
/// required canonical.
pub(super) async fn read_finalized_anchor(
    target: &EvmAnchorTarget,
    egress_contract: &HttpEgressContract,
    id: B256,
) -> Result<FinalizedAnchor, AnchorError> {
    let block = rpc_call(
        &target.rpc_url,
        egress_contract,
        "eth_getBlockByNumber",
        json!(["finalized", false]),
    )
    .await?;
    let block_number = parse_hex_u64(
        block
            .get("number")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("finalized block missing number".to_string()))?,
    )?;
    let block_hash = parse_rpc_b256(
        "finalized block hash",
        block
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("finalized block missing hash".to_string()))?,
    )?;
    let call = IChioAnchorRegistry::anchoredAtCall { id };
    let result = call_at_verified_block(
        target,
        egress_contract,
        call.abi_encode(),
        block_hash,
        block_number,
    )
    .await?;
    let raw = result
        .as_str()
        .ok_or_else(|| AnchorError::Rpc("eth_call anchoredAt did not return data".to_string()))?;
    let bytes = hex::decode(raw.trim_start_matches("0x"))
        .map_err(|error| AnchorError::Rpc(error.to_string()))?;
    let anchored_at = IChioAnchorRegistry::anchoredAtCall::abi_decode_returns(&bytes)
        .map_err(|error| AnchorError::Serialization(error.to_string()))?;
    Ok(FinalizedAnchor {
        block_number,
        anchored_at,
    })
}

async fn block_hash_at(
    target: &EvmAnchorTarget,
    egress_contract: &HttpEgressContract,
    block_number: u64,
) -> Result<B256, AnchorError> {
    let block = rpc_call(
        &target.rpc_url,
        egress_contract,
        "eth_getBlockByNumber",
        json!([format!("0x{block_number:x}"), false]),
    )
    .await?;
    parse_rpc_b256(
        "block hash",
        block
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("block missing hash".to_string()))?,
    )
}

async fn call_at_verified_block(
    target: &EvmAnchorTarget,
    egress_contract: &HttpEgressContract,
    call_data: Vec<u8>,
    block_hash: B256,
    block_number: u64,
) -> Result<Value, AnchorError> {
    let call = json!({
        "to": target.contract_address,
        "data": format!("0x{}", hex::encode(call_data)),
    });
    let eip1898_result = rpc_call(
        &target.rpc_url,
        egress_contract,
        "eth_call",
        json!([
            call.clone(),
            {
                "blockHash": format_b256(block_hash),
                "requireCanonical": true
            }
        ]),
    )
    .await;
    match eip1898_result {
        Ok(result) => Ok(result),
        Err(error) if is_ganache_block_object_unsupported_error(&error) => {
            rpc_call(
                &target.rpc_url,
                egress_contract,
                "eth_call",
                json!([call, format!("0x{block_number:x}")]),
            )
            .await
        }
        Err(error) => Err(error),
    }
}

fn is_ganache_block_object_unsupported_error(error: &AnchorError) -> bool {
    let AnchorError::Rpc(message) = error else {
        return false;
    };
    let lower = message.to_ascii_lowercase();
    message.contains("(code -32700)")
        && lower.contains("cannot wrap")
        && lower.contains("\"object\"")
        && lower.contains("json-rpc type")
}

/// Find the `Anchored` log for `tuple` emitted by the target contract in
/// this transaction. Returns its `anchoredAt`, or `None` when the receipt
/// carries no such log (the id was already anchored).
fn find_anchored_event(
    receipt: &Value,
    target: &EvmAnchorTarget,
    tuple: &AnchorTuple,
    tx_hash: B256,
    block_hash: B256,
    block_number: u64,
) -> Result<Option<u64>, AnchorError> {
    let contract = parse_validated_evm_anchor_target(target)?.contract;
    let receipt_tx_hash = receipt
        .get("transactionHash")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("receipt missing transactionHash".to_string()))?;
    if parse_rpc_b256("receipt transactionHash", receipt_tx_hash)? != tx_hash {
        return Err(AnchorError::Verification(
            "publication receipt transaction hash mismatch".to_string(),
        ));
    }
    let receipt_to = receipt
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("receipt missing to address".to_string()))?;
    if parse_nonzero_evm_address("receipt to address", receipt_to)? != contract {
        return Err(AnchorError::Verification(
            "publication receipt target contract mismatch".to_string(),
        ));
    }

    let expected_topics = [
        format_b256(keccak256(ANCHORED_EVENT_SIGNATURE.as_bytes())),
        format_b256(tuple.id()),
        format_b256(key_id_to_b256(&tuple.operator_key_id)),
        topic_for_u64(tuple.checkpoint_seq),
    ];
    let logs = receipt
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| AnchorError::Rpc("receipt missing logs".to_string()))?;
    for log in logs {
        let Some(address) = log.get("address").and_then(Value::as_str) else {
            continue;
        };
        if parse_nonzero_evm_address("log address", address)? != contract {
            continue;
        }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            continue;
        };
        if topics.len() != expected_topics.len()
            || !topics
                .iter()
                .zip(expected_topics.iter())
                .all(|(topic, expected)| topic_matches(topic, expected))
        {
            continue;
        }
        if !anchored_log_metadata_matches(log, tx_hash, block_hash, block_number)? {
            return Err(AnchorError::Verification(
                "Anchored log does not belong to the confirmed transaction block".to_string(),
            ));
        }
        let data = log
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| AnchorError::Rpc("Anchored log missing data".to_string()))?;
        let decoded = decode_anchored_data(data)?;
        if decoded.merkle_root != hash_to_b256(&tuple.merkle_root)
            || decoded.tree_size != tuple.tree_size
            || decoded.anchored_at == 0
        {
            return Err(AnchorError::Verification(
                "Anchored log does not match the checkpoint being confirmed".to_string(),
            ));
        }
        return Ok(Some(decoded.anchored_at));
    }
    Ok(None)
}

fn anchored_log_metadata_matches(
    log: &Value,
    tx_hash: B256,
    block_hash: B256,
    block_number: u64,
) -> Result<bool, AnchorError> {
    let log_tx_hash = log
        .get("transactionHash")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("Anchored log missing transactionHash".to_string()))?;
    if parse_rpc_b256("Anchored log transactionHash", log_tx_hash)? != tx_hash {
        return Ok(false);
    }
    let log_block_hash = log
        .get("blockHash")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("Anchored log missing blockHash".to_string()))?;
    if parse_rpc_b256("Anchored log blockHash", log_block_hash)? != block_hash {
        return Ok(false);
    }
    let log_block_number = log
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| AnchorError::Rpc("Anchored log missing blockNumber".to_string()))?;
    Ok(parse_hex_u64(log_block_number)? == block_number)
}

struct AnchoredData {
    merkle_root: B256,
    tree_size: u64,
    anchored_at: u64,
}

fn decode_anchored_data(data: &str) -> Result<AnchoredData, AnchorError> {
    let bytes = hex::decode(data.trim_start_matches("0x"))
        .map_err(|error| AnchorError::Rpc(error.to_string()))?;
    if bytes.len() != 32 * 3 {
        return Err(AnchorError::Rpc(
            "Anchored log data has invalid length".to_string(),
        ));
    }
    Ok(AnchoredData {
        merkle_root: word_b256(&bytes, 0),
        tree_size: word_u64(&bytes, 1)?,
        anchored_at: word_u64(&bytes, 2)?,
    })
}

fn word_b256(bytes: &[u8], index: usize) -> B256 {
    B256::from_slice(&bytes[index * 32..(index + 1) * 32])
}

fn word_u64(bytes: &[u8], index: usize) -> Result<u64, AnchorError> {
    let word = &bytes[index * 32..(index + 1) * 32];
    if word[..24].iter().any(|byte| *byte != 0) {
        return Err(AnchorError::Rpc(
            "Anchored uint64 word overflowed".to_string(),
        ));
    }
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(&word[24..]);
    Ok(u64::from_be_bytes(raw))
}

fn topic_for_u64(value: u64) -> String {
    format!("0x{value:064x}")
}

fn topic_matches(value: &Value, expected: &str) -> bool {
    value
        .as_str()
        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
}

fn parse_rpc_b256(label: &str, value: &str) -> Result<B256, AnchorError> {
    if value.trim() != value {
        return Err(AnchorError::Rpc(format!(
            "{label} must not include surrounding whitespace"
        )));
    }
    let raw = value
        .strip_prefix("0x")
        .ok_or_else(|| AnchorError::Rpc(format!("{label} must be 0x-prefixed")))?;
    if raw.len() != 64 {
        return Err(AnchorError::Rpc(format!("{label} must be a 32-byte hash")));
    }
    let bytes = hex::decode(raw)
        .map_err(|error| AnchorError::Rpc(format!("{label} is not valid hex: {error}")))?;
    Ok(B256::from_slice(&bytes))
}

/// Read the registry state for a checkpoint signed by the pinned Checkpoint
/// key at the latest finalized block. Sequencing is the checkpoint log's
/// job, not the chain's: this reports only whether the id is anchored.
pub async fn inspect_publication_guard(
    target: &EvmAnchorTarget,
    checkpoint: &KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
    egress_contract: &HttpEgressContract,
) -> Result<EvmPublicationGuard, AnchorError> {
    let verified = verify_operator_inputs(target, checkpoint, binding, expected_operator, keys)?;
    let tuple = AnchorTuple::from_checkpoint(expected_operator.subject, verified.checkpoint())?;
    ensure_target_chain(target, egress_contract).await?;
    let finalized = read_finalized_anchor(target, egress_contract, tuple.id()).await?;
    Ok(EvmPublicationGuard {
        chain_id: target.chain_id.clone(),
        operator_key_id: tuple.operator_key_id,
        publisher_address: target.publisher_address.clone(),
        checkpoint_seq: tuple.checkpoint_seq,
        anchor_id: format_b256(tuple.id()),
        finalized_block_number: finalized.block_number,
        anchored_at: finalized.anchored_at,
    })
}

/// [`inspect_publication_guard`], refusing a checkpoint whose anchor id is
/// already recorded. An already recorded id needs confirmation, not a new
/// publication.
pub async fn ensure_publication_ready(
    target: &EvmAnchorTarget,
    checkpoint: &KernelCheckpoint,
    binding: &SignedWeb3IdentityBinding,
    expected_operator: &Web3OperatorPins,
    keys: &dyn RoleKeyResolver,
    egress_contract: &HttpEgressContract,
) -> Result<EvmPublicationGuard, AnchorError> {
    let guard = inspect_publication_guard(
        target,
        checkpoint,
        binding,
        expected_operator,
        keys,
        egress_contract,
    )
    .await?;
    if guard.anchored_at != 0 {
        return Err(AnchorError::Verification(format!(
            "checkpoint {} is already anchored on {} at {} (anchor id {})",
            guard.checkpoint_seq, guard.chain_id, guard.anchored_at, guard.anchor_id
        )));
    }
    Ok(guard)
}
