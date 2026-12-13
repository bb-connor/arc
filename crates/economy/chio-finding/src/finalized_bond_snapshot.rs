//! `chio.finding.finalized-bond-snapshot.v1`: the settlement observer's
//! signed reading of one collateral allocation at one finalized block.
//!
//! The observer attests to amounts and a bond operator at a particular block.
//! Independent deployment policy and authenticated allocation evidence must
//! confirm the seller and held amount. Settlement must also verify the bond
//! offer and the operator in the finalized vault terms. Neither a signature
//! nor a balance calculation supplies those checks.

use chio_core_types::canonical::JsonObject;
use chio_core_types::crypto::{ensure_schema_role, AuthorityRole, KeyId, RoleKeyResolver};
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use serde::{de, Deserialize, Deserializer, Serialize};

use crate::validate::{
    require_bounded_id, require_chain_hash, require_currency, require_hex64, require_i_json_u64,
    require_nonzero, FindingError,
};

/// Settlement-observer-signed finalized bond snapshot.
pub const FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1: &str =
    chio_core_types::signed_artifact::CHIO_FINDING_FINALIZED_BOND_SNAPSHOT_V1_SCHEMA;

/// The exact vault an allocation lives in. Every member is required: a
/// vault id without its chain and contract names nothing enforceable.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FindingVaultReference {
    pub chain_id: String,
    pub vault_contract: String,
    pub vault_id: String,
}

impl<'de> Deserialize<'de> for FindingVaultReference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            chain_id: String,
            vault_contract: String,
            vault_id: String,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        let value = Self {
            chain_id: wire.chain_id,
            vault_contract: wire.vault_contract,
            vault_id: wire.vault_id,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

impl FindingVaultReference {
    pub(crate) fn validate(&self) -> Result<(), FindingError> {
        require_bounded_id(&self.chain_id, "vault.chain_id")?;
        require_bounded_id(&self.vault_contract, "vault.vault_contract")?;
        require_bounded_id(&self.vault_id, "vault.vault_id")
    }
}

/// How final the observed block is. Closed vocabulary: a chain with
/// deterministic finality says so, and a probabilistic chain states the
/// confirmation depth it actually observed rather than asserting finality
/// it cannot prove.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FindingObservedFinality {
    Finalized,
    Confirmations { depth: u64 },
}

impl<'de> Deserialize<'de> for FindingObservedFinality {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Serde's external enum representation would also accept a map for
        // the unit variant and positional arrays for the confirmation depth.
        struct FinalityVisitor;

        impl<'de> de::Visitor<'de> for FinalityVisitor {
            type Value = FindingObservedFinality;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("the string finalized or a confirmations object")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value == "finalized" {
                    return Ok(FindingObservedFinality::Finalized);
                }
                Err(E::invalid_value(de::Unexpected::Str(value), &self))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Depth {
                    depth: u64,
                }

                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire {
                    confirmations: JsonObject<Depth>,
                }

                let wire = Wire::deserialize(de::value::MapAccessDeserializer::new(map))?;
                let JsonObject(Depth { depth }) = wire.confirmations;
                let finality = FindingObservedFinality::Confirmations { depth };
                finality.validate().map_err(de::Error::custom)?;
                Ok(finality)
            }
        }
        deserializer.deserialize_any(FinalityVisitor)
    }
}

impl FindingObservedFinality {
    fn validate(&self) -> Result<(), FindingError> {
        match self {
            FindingObservedFinality::Finalized => Ok(()),
            FindingObservedFinality::Confirmations { depth } => {
                require_nonzero(*depth, "observed_finality.depth")
            }
        }
    }
}

/// Finalized bond snapshot body.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct FindingFinalizedBondSnapshot {
    pub schema: String,
    /// Content-addressed: sha256 of the canonical body with `snapshot_id`
    /// cleared.
    pub snapshot_id: String,
    pub chain_id: String,
    pub vault_contract: String,
    pub vault_id: String,
    pub seller: KeyId,
    pub allocation_id: String,
    pub locked_amount: u64,
    pub held_amount: u64,
    pub slashed_amount: u64,
    /// One currency for all three amounts.
    pub currency: String,
    pub block_number: u64,
    pub block_hash: String,
    /// The finality policy this observation was taken under.
    pub finality_policy: String,
    pub observed_finality: FindingObservedFinality,
    /// Bond operator named in the terms, independently checked at settlement.
    pub operator_key_id: KeyId,
    pub observed_at: u64,
}

impl<'de> Deserialize<'de> for FindingFinalizedBondSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            snapshot_id: String,
            chain_id: String,
            vault_contract: String,
            vault_id: String,
            seller: KeyId,
            allocation_id: String,
            locked_amount: u64,
            held_amount: u64,
            slashed_amount: u64,
            currency: String,
            block_number: u64,
            block_hash: String,
            finality_policy: String,
            observed_finality: FindingObservedFinality,
            operator_key_id: KeyId,
            observed_at: u64,
        }
        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        let value = Self {
            schema: wire.schema,
            snapshot_id: wire.snapshot_id,
            chain_id: wire.chain_id,
            vault_contract: wire.vault_contract,
            vault_id: wire.vault_id,
            seller: wire.seller,
            allocation_id: wire.allocation_id,
            locked_amount: wire.locked_amount,
            held_amount: wire.held_amount,
            slashed_amount: wire.slashed_amount,
            currency: wire.currency,
            block_number: wire.block_number,
            block_hash: wire.block_hash,
            finality_policy: wire.finality_policy,
            observed_finality: wire.observed_finality,
            operator_key_id: wire.operator_key_id,
            observed_at: wire.observed_at,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

/// Settlement-observer-signed envelope for the snapshot.
pub type SignedFindingFinalizedBondSnapshot = SignedExportEnvelope<FindingFinalizedBondSnapshot>;

impl FindingFinalizedBondSnapshot {
    pub fn validate(&self) -> Result<(), FindingError> {
        if self.schema != FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1 {
            return Err(FindingError::UnsupportedSchema(self.schema.clone()));
        }
        require_hex64(&self.snapshot_id, "snapshot_id")?;
        self.vault().validate()?;
        require_hex64(&self.allocation_id, "allocation_id")?;
        require_nonzero(self.locked_amount, "locked_amount")?;
        require_i_json_u64(self.held_amount, "held_amount")?;
        require_i_json_u64(self.slashed_amount, "slashed_amount")?;
        let encumbered = self
            .held_amount
            .checked_add(self.slashed_amount)
            .ok_or(FindingError::AmountOverflow("finalized_bond_snapshot"))?;
        if encumbered > self.locked_amount {
            return Err(FindingError::InvalidField("held_amount"));
        }
        require_currency(&self.currency, "currency")?;
        require_nonzero(self.block_number, "block_number")?;
        require_chain_hash(&self.block_hash, "block_hash")?;
        require_bounded_id(&self.finality_policy, "finality_policy")?;
        self.observed_finality.validate()?;
        require_nonzero(self.observed_at, "observed_at")?;
        self.verify_snapshot_id()
    }

    /// The vault this snapshot observed, as the reference the enforcement
    /// artifact carries.
    #[must_use]
    pub fn vault(&self) -> FindingVaultReference {
        FindingVaultReference {
            chain_id: self.chain_id.clone(),
            vault_contract: self.vault_contract.clone(),
            vault_id: self.vault_id.clone(),
        }
    }

    /// Arithmetic remainder of the reported amounts. This calculation cannot
    /// establish the hold source, current spendability or the allocation cap.
    pub fn live_allocated_collateral(&self) -> Result<u64, FindingError> {
        let encumbered = self
            .held_amount
            .checked_add(self.slashed_amount)
            .ok_or(FindingError::AmountOverflow("finalized_bond_snapshot"))?;
        self.locked_amount
            .checked_sub(encumbered)
            .ok_or(FindingError::AmountOverflow("finalized_bond_snapshot"))
    }

    /// Recompute and compare the content-addressed snapshot id.
    pub fn verify_snapshot_id(&self) -> Result<(), FindingError> {
        let expected = compute_snapshot_id(self)?;
        if expected == self.snapshot_id {
            Ok(())
        } else {
            Err(FindingError::ArtifactIdMismatch("snapshot_id"))
        }
    }
}

/// Content-addressed snapshot id: sha256 over the canonical body with
/// `snapshot_id` cleared.
pub fn compute_snapshot_id(
    snapshot: &FindingFinalizedBondSnapshot,
) -> Result<String, FindingError> {
    let mut body = snapshot.clone();
    body.snapshot_id = String::new();
    let bytes =
        chio_core_types::canonical_json_bytes(&body).map_err(|_| FindingError::Canonicalization)?;
    Ok(chio_core_types::crypto::sha256_hex(&bytes))
}

/// Authenticate the signed reading under the independently pinned Subject.
/// Its signer must be distinct from the seller. Consumers still need the
/// authenticated allocation's seller, the observer's lifecycle and trusted
/// time, the operator offer, finalized terms and fresh hold evidence.
pub fn verify_signed_finalized_bond_snapshot(
    signed: &SignedFindingFinalizedBondSnapshot,
    pinned_settlement_observer: &KeyId,
    keys: &dyn RoleKeyResolver,
) -> Result<(), FindingError> {
    if signed.signer != *pinned_settlement_observer
        || signed.body.seller == *pinned_settlement_observer
    {
        return Err(FindingError::AuthorityMismatch("finalized_bond_snapshot"));
    }
    signed.body.validate()?;
    ensure_schema_role(
        FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1,
        AuthorityRole::Subject,
    )
    .map_err(|_| FindingError::AuthorityMismatch("finalized_bond_snapshot"))?;
    crate::envelope::verify_pinned_envelope(
        signed,
        pinned_settlement_observer,
        "finalized_bond_snapshot",
        keys,
    )
}

impl chio_core_types::receipt::lineage::SignedExportPayload for FindingFinalizedBondSnapshot {
    const SCHEMA_ID: &'static str = FINDING_FINALIZED_BOND_SNAPSHOT_SCHEMA_V1;
}
