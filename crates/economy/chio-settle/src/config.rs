use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use chio_core::canonical::JsonObject;
use chio_core::crypto::KeyId;
use chio_core::web3::trust_profile::Web3FinalityMode;
use chio_egress_contract::HttpEgressContract;
use reqwest::Url;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::SettlementError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSubstrateMode {
    #[default]
    LocalKernelSignedCheckpointV1,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettlementEvidenceConfig {
    #[serde(default)]
    pub mode: EvidenceSubstrateMode,
    #[serde(default = "default_evidence_flag")]
    pub durable_receipts: bool,
    #[serde(default = "default_evidence_flag")]
    pub checkpoint_statements: bool,
    #[serde(default = "default_evidence_flag")]
    pub signer_matches_receipts: bool,
}

impl Default for SettlementEvidenceConfig {
    fn default() -> Self {
        Self {
            mode: EvidenceSubstrateMode::LocalKernelSignedCheckpointV1,
            durable_receipts: true,
            checkpoint_statements: true,
            signer_matches_receipts: true,
        }
    }
}

impl SettlementEvidenceConfig {
    pub fn validate(&self) -> Result<(), SettlementError> {
        match self.mode {
            EvidenceSubstrateMode::LocalKernelSignedCheckpointV1 => {}
        }

        if !self.durable_receipts {
            return Err(SettlementError::invalid_input(
                "web3 settlement requires durable local receipt storage",
            ));
        }
        if !self.checkpoint_statements {
            return Err(SettlementError::invalid_input(
                "web3 settlement requires kernel-signed checkpoint statements",
            ));
        }
        if !self.signer_matches_receipts {
            return Err(SettlementError::invalid_input(
                "web3 settlement requires checkpoint signer equality with receipt kernel keys",
            ));
        }
        Ok(())
    }
}

fn default_evidence_flag() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SettlementOracleAuthority {
    #[default]
    ChioLinkReceiptEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettlementOracleConfig {
    #[serde(default)]
    pub authority: SettlementOracleAuthority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_resolver_contract: Option<String>,
}

impl Default for SettlementOracleConfig {
    fn default() -> Self {
        Self {
            authority: SettlementOracleAuthority::ChioLinkReceiptEvidence,
            price_resolver_contract: None,
        }
    }
}

impl SettlementOracleConfig {
    pub fn validate(&self) -> Result<(), SettlementError> {
        match self.authority {
            SettlementOracleAuthority::ChioLinkReceiptEvidence => {}
        }

        if self
            .price_resolver_contract
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(SettlementError::invalid_input(
                "settlement oracle price_resolver_contract must not be empty",
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettlementAmountTier {
    pub upper_bound_units: u64,
    pub dispute_window_secs: u64,
    pub min_confirmations: u32,
    pub finality_mode: Web3FinalityMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettlementPolicyConfig {
    pub chio_minor_unit_decimals: u8,
    pub token_minor_unit_decimals: u8,
    pub tiers: Vec<SettlementAmountTier>,
}

impl Default for SettlementPolicyConfig {
    fn default() -> Self {
        Self {
            chio_minor_unit_decimals: 2,
            token_minor_unit_decimals: 6,
            tiers: vec![
                SettlementAmountTier {
                    upper_bound_units: 1_000,
                    dispute_window_secs: 0,
                    min_confirmations: 1,
                    finality_mode: Web3FinalityMode::OptimisticL2,
                },
                SettlementAmountTier {
                    upper_bound_units: 100_000,
                    dispute_window_secs: 3_600,
                    min_confirmations: 1,
                    finality_mode: Web3FinalityMode::OptimisticL2,
                },
                SettlementAmountTier {
                    upper_bound_units: 1_000_000,
                    dispute_window_secs: 14_400,
                    min_confirmations: 12,
                    finality_mode: Web3FinalityMode::L1Finalized,
                },
                SettlementAmountTier {
                    upper_bound_units: u64::MAX,
                    dispute_window_secs: 86_400,
                    min_confirmations: 64,
                    finality_mode: Web3FinalityMode::L1Finalized,
                },
            ],
        }
    }
}

impl SettlementPolicyConfig {
    pub fn validate(&self) -> Result<(), SettlementError> {
        if self.tiers.is_empty() {
            return Err(SettlementError::invalid_input(
                "settlement policy requires at least one amount tier",
            ));
        }
        if self.token_minor_unit_decimals < self.chio_minor_unit_decimals {
            return Err(SettlementError::invalid_input(
                "token decimals must be >= Chio monetary minor-unit decimals",
            ));
        }
        let mut last_bound = 0_u64;
        for (index, tier) in self.tiers.iter().enumerate() {
            if tier.upper_bound_units < last_bound {
                return Err(SettlementError::invalid_input(format!(
                    "settlement tier {index} upper bound regresses"
                )));
            }
            if tier.min_confirmations == 0 {
                return Err(SettlementError::invalid_input(format!(
                    "settlement tier {index} must require at least one confirmation"
                )));
            }
            last_bound = tier.upper_bound_units;
        }
        Ok(())
    }

    #[must_use]
    pub fn tier_for_amount(&self, units: u64) -> &SettlementAmountTier {
        self.tiers
            .iter()
            .find(|tier| units <= tier.upper_bound_units)
            .unwrap_or_else(|| match self.tiers.last() {
                Some(tier) => tier,
                None => unreachable!("settlement policy is validated before use"),
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "JsonObject<SettlementChainConfigFields>")]
pub struct SettlementChainConfig {
    pub chain_id: String,
    pub network_name: String,
    pub rpc_url: String,
    pub egress_contract: HttpEgressContract,
    pub escrow_contract: String,
    pub bond_vault_contract: String,
    pub anchor_registry_contract: String,
    /// Chain account that submits transactions. The RPC node or wallet holds its key.
    pub operator_address: String,
    /// The operator's Subject key. It is the only source of `operatorKeyId` on chain.
    pub operator_key_id: KeyId,
    pub release_key_store: SettlementReleaseKeyStoreConfig,
    pub settlement_token_symbol: String,
    pub settlement_token_address: String,
    pub oracle: SettlementOracleConfig,
    pub evidence_substrate: SettlementEvidenceConfig,
    pub policy: SettlementPolicyConfig,
    pub kernel_authority: SettlementKernelAuthority,
    /// Independently configured Capability signers of capital execution instructions.
    pub trusted_capital_issuers: BTreeSet<KeyId>,
    /// Independently configured TrustServiceAttestation signers of credit bonds.
    pub trusted_bond_issuers: BTreeSet<KeyId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettlementChainConfigFields {
    chain_id: String,
    network_name: String,
    rpc_url: String,
    egress_contract: HttpEgressContract,
    escrow_contract: String,
    bond_vault_contract: String,
    anchor_registry_contract: String,
    operator_address: String,
    operator_key_id: KeyId,
    release_key_store: SettlementReleaseKeyStoreConfig,
    settlement_token_symbol: String,
    settlement_token_address: String,
    #[serde(default)]
    oracle: SettlementOracleConfig,
    #[serde(default)]
    evidence_substrate: SettlementEvidenceConfig,
    policy: SettlementPolicyConfig,
    kernel_authority: SettlementKernelAuthority,
    #[serde(deserialize_with = "deserialize_signer_ids")]
    trusted_capital_issuers: BTreeSet<KeyId>,
    #[serde(deserialize_with = "deserialize_signer_ids")]
    trusted_bond_issuers: BTreeSet<KeyId>,
}

impl TryFrom<JsonObject<SettlementChainConfigFields>> for SettlementChainConfig {
    type Error = SettlementError;

    fn try_from(
        JsonObject(fields): JsonObject<SettlementChainConfigFields>,
    ) -> Result<Self, Self::Error> {
        let config = Self {
            chain_id: fields.chain_id,
            network_name: fields.network_name,
            rpc_url: fields.rpc_url,
            egress_contract: fields.egress_contract,
            escrow_contract: fields.escrow_contract,
            bond_vault_contract: fields.bond_vault_contract,
            anchor_registry_contract: fields.anchor_registry_contract,
            operator_address: fields.operator_address,
            operator_key_id: fields.operator_key_id,
            release_key_store: fields.release_key_store,
            settlement_token_symbol: fields.settlement_token_symbol,
            settlement_token_address: fields.settlement_token_address,
            oracle: fields.oracle,
            evidence_substrate: fields.evidence_substrate,
            policy: fields.policy,
            kernel_authority: fields.kernel_authority,
            trusted_capital_issuers: fields.trusted_capital_issuers,
            trusted_bond_issuers: fields.trusted_bond_issuers,
        };
        config.validate_authorities()?;
        Ok(config)
    }
}

/// Location of the `chio_lms` one-time key store owned by the process that
/// authorizes releases. Both paths are required and have no default. The
/// service refuses to start when the store does not open.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettlementReleaseKeyStoreConfig {
    pub database_path: PathBuf,
    pub marker_path: PathBuf,
}

impl SettlementReleaseKeyStoreConfig {
    pub fn validate(&self) -> Result<(), SettlementError> {
        if self.database_path.as_os_str().is_empty() || self.marker_path.as_os_str().is_empty() {
            return Err(SettlementError::invalid_input(
                "settlement config release_key_store requires database_path and marker_path",
            ));
        }
        if self.database_path == self.marker_path {
            return Err(SettlementError::invalid_input(
                "settlement config release_key_store paths must differ",
            ));
        }
        Ok(())
    }
}

/// Receipt signer IDs permitted to authorize an escrow release.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "JsonObject<SettlementKernelAuthorityFields>")]
pub struct SettlementKernelAuthority {
    pub trusted_receipt_signers: BTreeSet<KeyId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettlementKernelAuthorityFields {
    #[serde(deserialize_with = "deserialize_signer_ids")]
    trusted_receipt_signers: BTreeSet<KeyId>,
}

impl TryFrom<JsonObject<SettlementKernelAuthorityFields>> for SettlementKernelAuthority {
    type Error = SettlementError;

    fn try_from(
        JsonObject(fields): JsonObject<SettlementKernelAuthorityFields>,
    ) -> Result<Self, Self::Error> {
        let authority = Self {
            trusted_receipt_signers: fields.trusted_receipt_signers,
        };
        authority.validate()?;
        Ok(authority)
    }
}

// Ordinary set deserialization would silently discard repeated IDs. Check each
// entry while streaming the original sequence, before any duplicate is lost.
fn deserialize_signer_ids<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<KeyId>, D::Error> {
    struct SignerIds;

    impl<'de> Visitor<'de> for SignerIds {
        type Value = BTreeSet<KeyId>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of unique settlement signer key IDs")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut ids = BTreeSet::new();
            while let Some(id) = seq.next_element::<KeyId>()? {
                if !ids.insert(id) {
                    return Err(de::Error::custom("duplicate settlement signer key ID"));
                }
            }
            Ok(ids)
        }
    }
    deserializer.deserialize_seq(SignerIds)
}

impl SettlementKernelAuthority {
    pub fn validate(&self) -> Result<(), SettlementError> {
        if self.trusted_receipt_signers.is_empty() {
            return Err(SettlementError::invalid_input(
                "settlement config kernel_authority.trusted_receipt_signers must name at least one receipt signer",
            ));
        }
        Ok(())
    }

    /// Check membership only. The verifier must independently resolve the
    /// receipt signer under the Receipt role and verify the signature.
    #[must_use]
    pub fn trusts(&self, key: &KeyId) -> bool {
        self.trusted_receipt_signers.contains(key)
    }
}

fn validate_settlement_authorities(
    operator: &KeyId,
    kernel: &SettlementKernelAuthority,
    capital: &BTreeSet<KeyId>,
    bond: &BTreeSet<KeyId>,
) -> Result<(), SettlementError> {
    kernel.validate()?;
    if *operator == KeyId::from_bytes([0; 32]) {
        return Err(SettlementError::invalid_input(
            "settlement config operator_key_id must not be zero",
        ));
    }
    if kernel.trusts(operator) || capital.contains(operator) || bond.contains(operator) {
        return Err(SettlementError::invalid_input(
            "settlement operator must be distinct from receipt, capital and bond issuers",
        ));
    }
    for (name, ids) in [
        ("trusted_capital_issuers", capital),
        ("trusted_bond_issuers", bond),
    ] {
        if ids.is_empty() {
            return Err(SettlementError::invalid_input(format!(
                "settlement config {name} must name at least one issuer"
            )));
        }
    }
    if !capital.is_disjoint(bond)
        || !kernel.trusted_receipt_signers.is_disjoint(capital)
        || !kernel.trusted_receipt_signers.is_disjoint(bond)
    {
        return Err(SettlementError::invalid_input(
            "settlement receipt, capital and credit bond signer IDs must be pairwise disjoint",
        ));
    }
    Ok(())
}

impl SettlementChainConfig {
    /// Enforce the same authority boundary for parsed and programmatic configurations.
    pub fn validate_authorities(&self) -> Result<(), SettlementError> {
        validate_settlement_authorities(
            &self.operator_key_id,
            &self.kernel_authority,
            &self.trusted_capital_issuers,
            &self.trusted_bond_issuers,
        )
    }

    pub fn validate(&self) -> Result<(), SettlementError> {
        for (value, label) in [
            (self.chain_id.as_str(), "chain_id"),
            (self.network_name.as_str(), "network_name"),
            (self.rpc_url.as_str(), "rpc_url"),
            (self.escrow_contract.as_str(), "escrow_contract"),
            (self.bond_vault_contract.as_str(), "bond_vault_contract"),
            (
                self.anchor_registry_contract.as_str(),
                "anchor_registry_contract",
            ),
            (self.operator_address.as_str(), "operator_address"),
            (
                self.settlement_token_symbol.as_str(),
                "settlement_token_symbol",
            ),
            (
                self.settlement_token_address.as_str(),
                "settlement_token_address",
            ),
        ] {
            if value.trim().is_empty() {
                return Err(SettlementError::invalid_input(format!(
                    "settlement config {label} is required"
                )));
            }
        }
        self.release_key_store.validate()?;
        self.oracle.validate()?;
        self.evidence_substrate.validate()?;
        self.policy.validate()?;
        self.validate_authorities()?;
        self.validate_rpc_egress_contract()?;
        Ok(())
    }

    pub fn validate_rpc_egress_contract(&self) -> Result<(), SettlementError> {
        self.egress_contract
            .validate_dispatchable_with_pinned_dns()
            .map_err(|error| {
                SettlementError::invalid_input(format!(
                    "invalid settlement RPC HttpEgressContract: {error}"
                ))
            })?;
        // Validate scheme/authority and reject IP-literal loopback/link-local
        // hosts here. Hostname address-class is enforced at connect time by the
        // contract's pinned ContractDnsResolver (see client_builder_with_contract),
        // so this validation does not resolve DNS itself: a config-time lookup
        // would be redundant, fail offline, and be open to TOCTOU drift.
        self.egress_contract
            .enforce_url(&self.rpc_url, 0)
            .map_err(|error| {
                SettlementError::invalid_input(format!(
                    "settlement RPC URL is not allowed by HttpEgressContract: {error}"
                ))
            })?;
        Ok(())
    }
}

pub fn settlement_devnet_rpc_egress_contract(
    rpc_url: &str,
) -> Result<HttpEgressContract, SettlementError> {
    devnet_rpc_egress_contract_for_url("chio-settle-devnet-rpc", rpc_url)
}

fn devnet_rpc_egress_contract_for_url(
    namespace: &str,
    rpc_url: &str,
) -> Result<HttpEgressContract, SettlementError> {
    let url = Url::parse(rpc_url)
        .map_err(|error| SettlementError::invalid_input(format!("invalid RPC URL: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| SettlementError::invalid_input("RPC URL must include a host"))?;
    if !rpc_host_is_loopback(host) {
        return Err(SettlementError::invalid_input(
            "devnet settlement RPC egress contract requires a loopback RPC URL",
        ));
    }

    let mut allowed_schemes = BTreeSet::new();
    allowed_schemes.insert(url.scheme().to_ascii_lowercase());
    let mut allowed_authority_set = BTreeSet::new();
    allowed_authority_set.insert(normalized_rpc_authority(&url, host));
    let contract = HttpEgressContract {
        tenant_egress_namespace: namespace.to_string(),
        allowed_schemes,
        allowed_authority_set,
        deny_loopback: false,
        deny_link_local: true,
        max_redirect_chain: 0,
        max_response_bytes: 64 * 1024 * 1024,
        private_network_allowances: Default::default(),
    };
    contract
        .validate_dispatchable_with_pinned_dns()
        .map_err(|error| {
            SettlementError::invalid_input(format!(
                "invalid settlement RPC HttpEgressContract: {error}"
            ))
        })?;
    contract.enforce_url_with_dns(rpc_url, 0).map_err(|error| {
        SettlementError::invalid_input(format!(
            "settlement RPC URL is not allowed by HttpEgressContract: {error}"
        ))
    })?;
    Ok(contract)
}

fn normalized_rpc_authority(url: &Url, host: &str) -> String {
    let host = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

fn rpc_host_is_loopback(host: &str) -> bool {
    matches!(
        host.trim_end_matches('.').to_ascii_lowercase().as_str(),
        "localhost" | "localhost.localdomain"
    ) || host
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevnetContracts {
    pub anchor_registry: String,
    pub escrow: String,
    pub bond_vault: String,
    pub price_resolver: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevnetMocks {
    pub eth_usd_feed: String,
    pub sequencer_uptime_feed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevnetAccounts {
    pub admin: String,
    pub beneficiary: String,
    pub depositor: String,
    pub principal: String,
    pub outsider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalDevnetDeployment {
    pub manifest_id: String,
    pub network_name: String,
    pub chain_id: String,
    pub rpc_url: String,
    pub deployed_at: String,
    pub settlement_token_symbol: String,
    pub settlement_token_address: String,
    pub contracts: DevnetContracts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mocks: Option<DevnetMocks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<DevnetAccounts>,
}

impl LocalDevnetDeployment {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, SettlementError> {
        const MAX_DEPLOYMENT_BYTES: usize = 1024 * 1024;
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(SettlementError::InvalidInput(
                "deployment must be a regular file".to_owned(),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_DEPLOYMENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        chio_core::canonical::UntrustedJsonText::from_wire(&bytes, MAX_DEPLOYMENT_BYTES)
            .and_then(|input| input.decode_signed())
            .map_err(chio_core::canonical::SharedUntrustedJsonError::from)
            .map_err(Into::into)
    }

    /// The deployment names contracts only. The caller selects the chain
    /// account, the operator Subject key and the release key store.
    pub fn into_chain_config(
        self,
        operator_address: String,
        operator_key_id: KeyId,
        release_key_store: SettlementReleaseKeyStoreConfig,
        kernel_authority: SettlementKernelAuthority,
        trusted_capital_issuers: BTreeSet<KeyId>,
        trusted_bond_issuers: BTreeSet<KeyId>,
    ) -> Result<SettlementChainConfig, SettlementError> {
        release_key_store.validate()?;
        validate_settlement_authorities(
            &operator_key_id,
            &kernel_authority,
            &trusted_capital_issuers,
            &trusted_bond_issuers,
        )?;
        let egress_contract = settlement_devnet_rpc_egress_contract(&self.rpc_url)?;
        Ok(SettlementChainConfig {
            chain_id: self.chain_id,
            network_name: self.network_name,
            rpc_url: self.rpc_url,
            egress_contract,
            escrow_contract: self.contracts.escrow,
            bond_vault_contract: self.contracts.bond_vault,
            anchor_registry_contract: self.contracts.anchor_registry,
            operator_address,
            operator_key_id,
            release_key_store,
            settlement_token_symbol: self.settlement_token_symbol,
            settlement_token_address: self.settlement_token_address,
            oracle: SettlementOracleConfig {
                authority: SettlementOracleAuthority::ChioLinkReceiptEvidence,
                price_resolver_contract: Some(self.contracts.price_resolver),
            },
            evidence_substrate: SettlementEvidenceConfig::default(),
            policy: SettlementPolicyConfig::default(),
            kernel_authority,
            trusted_capital_issuers,
            trusted_bond_issuers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use chio_core::crypto::{registered_wrapper_schema_role, AuthorityRole, Keypair};
    use chio_core::receipt::body::CHIO_RECEIPT_SCHEMA;
    use chio_credit::{CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA, CREDIT_BOND_ARTIFACT_SCHEMA};
    use chio_test_support::prelude::*;

    const RECEIPT_ID: KeyId = KeyId::from_bytes([0xa7; 32]);
    const CAPITAL_ID: KeyId = KeyId::from_bytes([0xb8; 32]);
    const BOND_ID: KeyId = KeyId::from_bytes([0xc9; 32]);
    const OPERATOR_ID: KeyId = KeyId::from_bytes([0xd1; 32]);
    const OPERATOR_ADDRESS: &str = "0x5000000000000000000000000000000000000001";

    fn sample_release_key_store() -> SettlementReleaseKeyStoreConfig {
        SettlementReleaseKeyStoreConfig {
            database_path: PathBuf::from("/var/lib/chio/release-keys.sqlite"),
            marker_path: PathBuf::from("/var/lib/chio/release-keys.marker"),
        }
    }

    fn load_devnet(
        kernel_authority: SettlementKernelAuthority,
        trusted_capital_issuers: BTreeSet<KeyId>,
        trusted_bond_issuers: BTreeSet<KeyId>,
    ) -> Result<SettlementChainConfig, SettlementError> {
        sample_deployment().into_chain_config(
            OPERATOR_ADDRESS.to_string(),
            OPERATOR_ID,
            sample_release_key_store(),
            kernel_authority,
            trusted_capital_issuers,
            trusted_bond_issuers,
        )
    }

    fn sample_kernel_authority() -> SettlementKernelAuthority {
        SettlementKernelAuthority {
            trusted_receipt_signers: BTreeSet::from([RECEIPT_ID]),
        }
    }

    fn sample_deployment() -> LocalDevnetDeployment {
        LocalDevnetDeployment {
            manifest_id: "chio.web3-deployment.local-devnet.v1".to_string(),
            network_name: "ganache-devnet".to_string(),
            chain_id: "eip155:31337".to_string(),
            rpc_url: "http://127.0.0.1:8545".to_string(),
            deployed_at: "2026-04-02T00:00:00Z".to_string(),
            settlement_token_symbol: "USDC".to_string(),
            settlement_token_address: "0x6000000000000000000000000000000000000001".to_string(),
            contracts: DevnetContracts {
                anchor_registry: "0x1000000000000000000000000000000000000002".to_string(),
                escrow: "0x1000000000000000000000000000000000000003".to_string(),
                bond_vault: "0x1000000000000000000000000000000000000004".to_string(),
                price_resolver: "0x1000000000000000000000000000000000000005".to_string(),
            },
            mocks: None,
            accounts: None,
        }
    }

    fn sample_chain_config() -> SettlementChainConfig {
        SettlementChainConfig {
            chain_id: "eip155:8453".to_string(),
            network_name: "base-mainnet".to_string(),
            rpc_url: "http://127.0.0.1:8545".to_string(),
            egress_contract: settlement_devnet_rpc_egress_contract("http://127.0.0.1:8545")
                .test_unwrap(),
            escrow_contract: "0x1000000000000000000000000000000000000001".to_string(),
            bond_vault_contract: "0x2000000000000000000000000000000000000001".to_string(),
            anchor_registry_contract: "0x4000000000000000000000000000000000000001".to_string(),
            operator_address: OPERATOR_ADDRESS.to_string(),
            operator_key_id: OPERATOR_ID,
            release_key_store: sample_release_key_store(),
            settlement_token_symbol: "USDC".to_string(),
            settlement_token_address: "0x6000000000000000000000000000000000000001".to_string(),
            oracle: SettlementOracleConfig::default(),
            evidence_substrate: SettlementEvidenceConfig::default(),
            policy: SettlementPolicyConfig::default(),
            kernel_authority: sample_kernel_authority(),
            trusted_capital_issuers: BTreeSet::from([CAPITAL_ID]),
            trusted_bond_issuers: BTreeSet::from([BOND_ID]),
        }
    }

    const EMPTY_KERNEL_AUTHORITY: &str =
        "invalid input: settlement config kernel_authority.trusted_receipt_signers must name at least one receipt signer";

    #[test]
    fn chain_config_refuses_empty_kernel_authority() {
        let mut config = sample_chain_config();
        config.kernel_authority.trusted_receipt_signers.clear();

        let error = config.validate().test_unwrap_err();
        assert_eq!(error.to_string(), EMPTY_KERNEL_AUTHORITY);
    }

    #[test]
    fn chain_config_refuses_duplicate_kernel_keys() {
        let mut value = serde_json::to_value(sample_chain_config()).test_unwrap();
        *value
            .pointer_mut("/kernel_authority/trusted_receipt_signers")
            .test_unwrap() = serde_json::json!([RECEIPT_ID, RECEIPT_ID]);

        let error = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap_err();
        assert_eq!(error.to_string(), "duplicate settlement signer key ID");
    }

    #[test]
    fn chain_config_refuses_empty_kernel_authority_at_parse() {
        let mut value = serde_json::to_value(sample_chain_config()).test_unwrap();
        *value
            .pointer_mut("/kernel_authority/trusted_receipt_signers")
            .test_unwrap() = serde_json::json!([]);

        let error = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap_err();
        assert_eq!(error.to_string(), EMPTY_KERNEL_AUTHORITY);
    }

    #[test]
    fn chain_config_refuses_unknown_kernel_authority_field_at_parse() {
        let mut value = serde_json::to_value(sample_chain_config()).test_unwrap();
        value
            .get_mut("kernel_authority")
            .test_unwrap()
            .as_object_mut()
            .test_unwrap()
            .insert("fallback".into(), serde_json::json!(true));

        let error = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown field `fallback`, expected `trusted_receipt_signers`"
        );
    }

    #[test]
    fn chain_config_round_trips_kernel_authority() {
        let config = sample_chain_config();
        let value = serde_json::to_value(&config).test_unwrap();

        let parsed = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap();
        assert_eq!(parsed, config);
        parsed.validate().test_unwrap();
    }

    #[test]
    fn chain_config_preserves_optional_non_authority_defaults() {
        let config = sample_chain_config();
        let mut value = serde_json::to_value(&config).test_unwrap();
        let object = value.as_object_mut().test_unwrap();
        object.remove("oracle").test_unwrap();
        object.remove("evidence_substrate").test_unwrap();
        let parsed: SettlementChainConfig = serde_json::from_value(value).test_unwrap();
        assert_eq!(parsed, config);
    }

    #[test]
    fn local_devnet_refuses_empty_kernel_authority_at_load() {
        let error = load_devnet(
            SettlementKernelAuthority {
                trusted_receipt_signers: BTreeSet::new(),
            },
            BTreeSet::from([CAPITAL_ID]),
            BTreeSet::from([BOND_ID]),
        )
        .test_unwrap_err();
        assert_eq!(error.to_string(), EMPTY_KERNEL_AUTHORITY);
    }

    #[test]
    fn chain_config_refuses_absent_kernel_authority_at_load() {
        let mut value = serde_json::to_value(sample_chain_config()).test_unwrap();
        let removed = value
            .as_object_mut()
            .test_expect("chain config serializes as an object")
            .remove("kernel_authority");
        assert!(removed.is_some());

        let error = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap_err();
        assert_eq!(error.to_string(), "missing field `kernel_authority`");
    }

    #[test]
    fn settlement_authorities_match_registered_verification_roles() {
        for (schema, role) in [
            (CHIO_RECEIPT_SCHEMA, AuthorityRole::Receipt),
            (
                CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
                AuthorityRole::Capability,
            ),
            (
                CREDIT_BOND_ARTIFACT_SCHEMA,
                AuthorityRole::TrustServiceAttestation,
            ),
        ] {
            assert_eq!(registered_wrapper_schema_role(schema), Some(role));
        }
    }

    #[test]
    fn kernel_authority_trusts_only_configured_receipt_ids() {
        let signer = Keypair::from_seed(&[7; 32]).public_key();
        let mut config = sample_chain_config();
        config
            .kernel_authority
            .trusted_receipt_signers
            .insert(signer.id());
        config.validate_authorities().test_unwrap();
        let raw = serde_json::to_string(&config).test_unwrap();
        assert!(raw.contains(&signer.id().to_hex()));
        assert!(!raw.contains(&signer.to_text()));
        let parsed: SettlementChainConfig = serde_json::from_str(&raw).test_unwrap();
        assert!(parsed.kernel_authority.trusts(&signer.id()));
        assert!(parsed.kernel_authority.trusts(&RECEIPT_ID));
        for id in [CAPITAL_ID, BOND_ID, KeyId::from_bytes([0xdd; 32])] {
            assert!(!parsed.kernel_authority.trusts(&id));
        }
    }

    #[test]
    fn kernel_authority_config_with_public_key_is_refused() {
        let key = Keypair::from_seed(&[7; 32]).public_key();
        for authority in [
            serde_json::json!({"trusted_keys": [key]}),
            serde_json::json!({"trusted_keys": [RECEIPT_ID], "trusted_receipt_signers": [RECEIPT_ID]}),
            serde_json::json!({"trusted_receipt_signers": [key]}),
            serde_json::json!([[RECEIPT_ID]]),
        ] {
            assert!(serde_json::from_value::<SettlementKernelAuthority>(authority).is_err());
        }
        let mut value = serde_json::to_value(sample_chain_config()).test_unwrap();
        value
            .as_object_mut()
            .test_unwrap()
            .insert("trusted_keys".into(), serde_json::json!([key]));
        let error = serde_json::from_value::<SettlementChainConfig>(value).test_unwrap_err();
        assert!(error.to_string().contains("unknown field `trusted_keys`"));
    }

    #[test]
    fn chain_config_refuses_noncanonical_ids_and_public_keys_in_every_set() {
        let key = Keypair::from_seed(&[7; 32]).public_key();
        let sample = serde_json::to_value(sample_chain_config()).test_unwrap();
        for (path, id) in [
            ("/kernel_authority/trusted_receipt_signers", RECEIPT_ID),
            ("/trusted_capital_issuers", CAPITAL_ID),
            ("/trusted_bond_issuers", BOND_ID),
        ] {
            let valid = id.to_hex();
            for invalid in [
                valid.to_uppercase(),
                format!("0x{valid}"),
                format!(" {valid}"),
                "a".repeat(63),
                "b".repeat(65),
                "z".repeat(64),
                key.to_text(),
            ] {
                let mut value = sample.clone();
                *value.pointer_mut(path).test_unwrap() = serde_json::json!([invalid]);
                assert!(
                    serde_json::from_value::<SettlementChainConfig>(value).is_err(),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn chain_config_requires_explicit_nonempty_unique_issuer_ids() {
        let sample = serde_json::to_value(sample_chain_config()).test_unwrap();
        for (field, id) in [
            ("trusted_capital_issuers", CAPITAL_ID),
            ("trusted_bond_issuers", BOND_ID),
        ] {
            let mut omitted = sample.clone();
            omitted
                .as_object_mut()
                .test_unwrap()
                .remove(field)
                .test_unwrap();
            let error = serde_json::from_value::<SettlementChainConfig>(omitted).test_unwrap_err();
            assert!(error
                .to_string()
                .contains(&format!("missing field `{field}`")));

            for bad in [
                serde_json::json!([]),
                serde_json::json!(null),
                serde_json::json!([id, id]),
            ] {
                let mut value = sample.clone();
                *value.get_mut(field).test_unwrap() = bad;
                assert!(serde_json::from_value::<SettlementChainConfig>(value).is_err());
            }
        }
    }

    #[test]
    fn chain_config_refuses_duplicate_authority_fields_before_projection() {
        let raw = serde_json::to_string(&sample_chain_config()).test_unwrap();
        for field in [
            "trusted_receipt_signers",
            "trusted_capital_issuers",
            "trusted_bond_issuers",
        ] {
            let label = format!(r#""{field}":"#);
            let repeated = raw.replacen(&label, &format!("{label}[],{label}"), 1);
            let error = serde_json::from_str::<SettlementChainConfig>(&repeated).test_unwrap_err();
            assert!(error
                .to_string()
                .contains(&format!("duplicate field `{field}`")));
        }
    }

    #[test]
    fn issuer_sets_must_be_disjoint_on_parse_validation_and_devnet_load() {
        for (capital, bond) in [
            (vec![CAPITAL_ID, RECEIPT_ID], vec![BOND_ID]),
            (vec![CAPITAL_ID], vec![BOND_ID, RECEIPT_ID]),
            (vec![CAPITAL_ID], vec![BOND_ID, CAPITAL_ID]),
            (vec![], vec![BOND_ID]),
            (vec![CAPITAL_ID], vec![]),
        ] {
            let mut config = sample_chain_config();
            config.trusted_capital_issuers = capital.into_iter().collect();
            config.trusted_bond_issuers = bond.into_iter().collect();
            let expected = config.validate_authorities().test_unwrap_err().to_string();
            assert_eq!(config.validate().test_unwrap_err().to_string(), expected);
            let encoded = serde_json::to_value(&config).test_unwrap();
            assert_eq!(
                serde_json::from_value::<SettlementChainConfig>(encoded)
                    .test_unwrap_err()
                    .to_string(),
                expected
            );
            let error = load_devnet(
                config.kernel_authority,
                config.trusted_capital_issuers,
                config.trusted_bond_issuers,
            )
            .test_unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn oracle_config_defaults_to_chio_link_receipt_evidence() {
        let config = sample_chain_config();
        assert_eq!(
            config.oracle.authority,
            SettlementOracleAuthority::ChioLinkReceiptEvidence
        );
        assert!(config.oracle.price_resolver_contract.is_none());
    }

    #[test]
    fn evidence_substrate_requires_durable_receipts() {
        let mut config = sample_chain_config();
        config.evidence_substrate.durable_receipts = false;

        let error = config.validate().test_unwrap_err();
        assert!(error.to_string().contains("durable local receipt storage"));
    }

    #[test]
    fn evidence_substrate_requires_checkpoint_statements() {
        let mut config = sample_chain_config();
        config.evidence_substrate.checkpoint_statements = false;

        let error = config.validate().test_unwrap_err();
        assert!(error
            .to_string()
            .contains("kernel-signed checkpoint statements"));
    }

    #[test]
    fn local_devnet_maps_price_resolver_as_reference_contract() {
        let config = load_devnet(
            sample_kernel_authority(),
            BTreeSet::from([CAPITAL_ID]),
            BTreeSet::from([BOND_ID]),
        )
        .test_unwrap();
        assert_eq!(config.operator_key_id, OPERATOR_ID);
        assert_eq!(config.release_key_store, sample_release_key_store());
        assert_eq!(
            config.anchor_registry_contract,
            "0x1000000000000000000000000000000000000002"
        );
        assert_eq!(config.kernel_authority, sample_kernel_authority());
        assert_eq!(config.trusted_capital_issuers, BTreeSet::from([CAPITAL_ID]));
        assert_eq!(config.trusted_bond_issuers, BTreeSet::from([BOND_ID]));
        assert_eq!(
            config.oracle.authority,
            SettlementOracleAuthority::ChioLinkReceiptEvidence
        );
        assert_eq!(
            config.oracle.price_resolver_contract.as_deref(),
            Some("0x1000000000000000000000000000000000000005")
        );
    }

    #[test]
    fn chain_config_requires_matching_rpc_egress_contract() {
        let mut config = sample_chain_config();
        config.egress_contract =
            settlement_devnet_rpc_egress_contract("http://127.0.0.1:9545").test_unwrap();

        let error = config.validate().test_unwrap_err();

        assert!(error.to_string().contains("HttpEgressContract"));
    }

    #[test]
    fn chain_config_does_not_self_authorize_rpc_url_authority() {
        for rpc_url in [
            "http://127.0.0.1:8545",
            "http://10.0.0.5:8545",
            "http://192.168.1.20:8545",
            "http://203.0.113.10:8545",
        ] {
            let mut config = sample_chain_config();
            config.rpc_url = rpc_url.to_string();
            config.egress_contract =
                settlement_devnet_rpc_egress_contract("http://127.0.0.1:9545").test_unwrap();

            let error = config.validate().test_unwrap_err();

            assert!(
                error.to_string().contains("HttpEgressContract"),
                "unexpected self-authorization denial for {rpc_url}: {error}"
            );
        }
    }

    #[test]
    fn devnet_rpc_egress_contract_only_authorizes_loopback() {
        assert!(settlement_devnet_rpc_egress_contract("http://127.0.0.1:8545").is_ok());
        assert!(settlement_devnet_rpc_egress_contract("http://localhost:8545").is_ok());
        for rpc_url in [
            "http://10.0.0.5:8545",
            "http://192.168.1.20:8545",
            "http://172.16.0.2:8545",
            "http://203.0.113.10:8545",
        ] {
            let error = settlement_devnet_rpc_egress_contract(rpc_url).test_unwrap_err();
            assert!(
                error.to_string().contains("requires a loopback RPC URL"),
                "unexpected devnet egress error for {rpc_url}: {error}"
            );
        }
    }

    #[test]
    fn operator_must_be_a_distinct_nonzero_key_id() {
        for operator in [KeyId::from_bytes([0; 32]), RECEIPT_ID, CAPITAL_ID, BOND_ID] {
            let mut config = sample_chain_config();
            config.operator_key_id = operator;
            assert!(config.validate().is_err(), "operator {operator:?} accepted");
            let encoded = serde_json::to_value(&config).test_unwrap();
            assert!(serde_json::from_value::<SettlementChainConfig>(encoded).is_err());
        }
    }

    #[test]
    fn release_key_store_paths_must_be_present_and_distinct() {
        let mut config = sample_chain_config();
        config.release_key_store.marker_path = config.release_key_store.database_path.clone();
        assert!(config.validate().is_err());
        config.release_key_store.marker_path = PathBuf::new();
        assert!(config.validate().is_err());
        let error = sample_deployment()
            .into_chain_config(
                OPERATOR_ADDRESS.to_string(),
                OPERATOR_ID,
                config.release_key_store,
                sample_kernel_authority(),
                BTreeSet::from([CAPITAL_ID]),
                BTreeSet::from([BOND_ID]),
            )
            .test_unwrap_err();
        assert!(error.to_string().contains("release_key_store"));
    }
}
