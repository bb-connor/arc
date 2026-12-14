//! EVM settlement wire and snapshot data types.

use chio_core::crypto::KeyId;

use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedEvmCall {
    pub from_address: String,
    pub to_address: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedErc20Approval {
    pub owner_address: String,
    pub token_address: String,
    pub spender_address: String,
    pub amount_minor_units: u128,
    pub(super) call: PreparedEvmCall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowDispatchRequest {
    pub dispatch_id: String,
    pub issued_at: u64,
    pub trust_profile_id: String,
    pub contract_package_id: String,
    pub capability_id: String,
    pub depositor_address: String,
    pub beneficiary_address: String,
    pub capital_instruction: SignedCapitalExecutionInstruction,
    /// Whether the settled receipt must carry a reconciled anchor proof.
    pub anchor_proof_required: bool,
    pub oracle_evidence_required_for_fx: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEscrowCreate {
    pub expected_escrow_id: String,
    pub capability_commitment: String,
    pub settlement_amount_minor_units: u128,
    pub dispatch: Web3SettlementDispatchArtifact,
    pub(super) call: PreparedEvmCall,
}

impl PreparedEscrowCreate {
    #[must_use]
    pub fn commitment(&self) -> SettlementCommitment {
        SettlementCommitment {
            chain_id: self.dispatch.chain_id.clone(),
            lane_kind: match self.dispatch.settlement_path {
                Web3SettlementPath::ReleaseAuthorization => "evm_release_authorization",
            }
            .to_string(),
            capability_commitment: self.capability_commitment.clone(),
            receipt_reference: self.dispatch.escrow_id.clone(),
            operator_identity: self.dispatch.beneficiary_address.clone(),
            settlement_amount: self.dispatch.settlement_amount.clone(),
        }
    }
}

/// A release that carries a one-time LM-OTS authorization from
/// `chio-web3-release`. Any account may submit it; settling moves no tokens.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedEscrowRelease {
    pub escrow_id: String,
    pub chain_id: String,
    pub receipt_hash: String,
    pub settlement_amount_minor_units: u128,
    pub(super) call: PreparedEvmCall,
}

#[derive(Debug, Clone)]
pub struct PreparedAuthorizedChannelEscrowReleaseV1 {
    pub(super) release: PreparedEscrowRelease,
    pub(super) authorization: crate::channel::ChannelReleaseAuthorizationBindingV1,
    pub(super) authorization_digest: String,
}

impl PreparedAuthorizedChannelEscrowReleaseV1 {
    #[must_use]
    pub const fn release(&self) -> &PreparedEscrowRelease {
        &self.release
    }

    #[must_use]
    pub const fn authorization(&self) -> &crate::channel::ChannelReleaseAuthorizationBindingV1 {
        &self.authorization
    }

    #[must_use]
    pub fn authorization_digest(&self) -> &str {
        &self.authorization_digest
    }

    pub fn canonical_call(&self) -> Result<Vec<u8>, SettlementError> {
        canonical_json_bytes(&self.release.call)
            .map_err(|error| SettlementError::Serialization(error.to_string()))
    }
}

/// Pays a settled escrow to its beneficiary. It needs no authorization.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedEscrowClaim {
    pub escrow_id: String,
    pub chain_id: String,
    pub(super) call: PreparedEvmCall,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedEscrowRefund {
    pub escrow_id: String,
    pub chain_id: String,
    pub(super) call: PreparedEvmCall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondLockRequest {
    pub principal_address: String,
    pub bond: SignedCreditBond,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedBondLock {
    pub vault_id: String,
    pub bond_id_hash: String,
    pub facility_id_hash: String,
    pub operator_key_id: KeyId,
    pub collateral_minor_units: u128,
    pub reserve_requirement_minor_units: u128,
    pub(super) call: PreparedEvmCall,
}

/// The single settlement of a bond, carrying a one-time LM-OTS authorization
/// over the complete slash distribution.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedBondSettlement {
    pub vault_id: String,
    pub chain_id: String,
    pub evidence_hash: String,
    pub slash_amount_minor_units: u128,
    pub(super) call: PreparedEvmCall,
}

/// Returns the unslashed collateral after settlement or expiry.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedBondWithdraw {
    pub vault_id: String,
    pub chain_id: String,
    pub(super) call: PreparedEvmCall,
}

/// Pays one beneficiary's credited share. It needs no authorization.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedBondClaim {
    pub vault_id: String,
    pub chain_id: String,
    pub beneficiary_address: String,
    pub(super) call: PreparedEvmCall,
}

mod sealed {
    use super::PreparedEvmCall;

    pub trait Sealed {
        fn call(&self) -> &PreparedEvmCall;
    }
}

pub trait PreparedEvmSubmission: sealed::Sealed {}

pub(super) fn prepared_submission_call<T: PreparedEvmSubmission + ?Sized>(
    prepared: &T,
) -> &PreparedEvmCall {
    sealed::Sealed::call(prepared)
}

macro_rules! prepared_evm_call_access {
    ($($type:ty),+ $(,)?) => {
        $(
            impl $type {
                #[must_use]
                pub const fn call(&self) -> &PreparedEvmCall {
                    &self.call
                }
            }

        )+
    };
}

macro_rules! prepared_evm_submission {
    ($($type:ty),+ $(,)?) => {
        $(

            impl sealed::Sealed for $type {
                fn call(&self) -> &PreparedEvmCall {
                    &self.call
                }
            }

            impl PreparedEvmSubmission for $type {}
        )+
    };
}

prepared_evm_call_access!(
    PreparedErc20Approval,
    PreparedEscrowCreate,
    PreparedEscrowRelease,
    PreparedEscrowClaim,
    PreparedEscrowRefund,
    PreparedBondLock,
    PreparedBondSettlement,
    PreparedBondWithdraw,
    PreparedBondClaim,
);

// Release, settlement, refund and withdraw leave only through a durable
// publisher. Claims pay a fixed recipient and anyone may send them.
prepared_evm_submission!(
    PreparedErc20Approval,
    PreparedEscrowCreate,
    PreparedEscrowClaim,
    PreparedBondLock,
    PreparedBondClaim,
);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvmLogEntry {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_index: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvmTransactionReceipt {
    pub tx_hash: String,
    pub block_number: u64,
    pub block_hash: String,
    pub status: bool,
    pub from_address: String,
    pub to_address: String,
    pub gas_used: u64,
    pub observed_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<EvmLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EscrowSnapshot {
    pub escrow_id: String,
    pub depositor_address: String,
    pub beneficiary_address: String,
    pub deadline: u64,
    pub deposited_minor_units: u128,
    pub released_minor_units: u128,
    pub settled: bool,
    pub claimed: bool,
    pub refunded: bool,
    pub remaining_minor_units: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvmBondSnapshot {
    pub vault_id: String,
    pub principal_address: String,
    pub operator_key_id: KeyId,
    pub expires_at: u64,
    pub observed_at: u64,
    pub locked_minor_units: u128,
    pub reserve_requirement_minor_units: u128,
    pub reserve_requirement_ratio_bps: u16,
    pub slashed_minor_units: u128,
    pub settled: bool,
    pub withdrawn: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcEnvelope {
    #[serde(rename = "jsonrpc")]
    pub(super) _jsonrpc: String,
    #[serde(rename = "id")]
    pub(super) _id: u64,
    pub(super) result: Option<Value>,
    pub(super) error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcError {
    pub(super) code: i64,
    pub(super) message: String,
    pub(super) data: Option<Value>,
}
