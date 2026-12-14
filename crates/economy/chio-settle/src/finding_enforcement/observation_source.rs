//! Strict remote chain and operator observation source.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chio_core::crypto::KeyId;
use chio_core::receipt::lineage::SignedBodyRef;
use chio_core::{canonical_json_bytes, sha256_hex};
use chio_egress_contract::{system_lookup, ContractLookup, HttpEgressContract};
use chio_finding::FindingObservedFinality;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use super::remote_http::{self, RemoteJsonClient};
use super::{
    FindingBondObservationRecheck, FindingBondObservationSource, FindingFinalityRequirement,
    ReconciledFindingEnforcement, VerifiedFindingEnforcement,
};
use crate::SettlementError;

pub const FINDING_BOND_OBSERVATION_REQUEST_SCHEMA: &str =
    "chio.finding.bond-observation-request.v1";
pub const FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA: &str =
    "chio.finding.bond-observation-response.v1";
pub const FINDING_BOND_OBSERVE_PATH: &str = "/v1/finding-bond-observations/observe";
pub const FINDING_BOND_RECONCILE_PATH: &str =
    "/v1/finding-bond-observations/observe-reconciliation";

const MAX_OBSERVATION_REQUEST_BYTES: usize = 64 * 1024;
const MAX_OBSERVATION_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingBondObservationOperation {
    Observe,
    ObserveReconciliation,
}

impl FindingBondObservationOperation {
    const fn path(self) -> &'static str {
        match self {
            Self::Observe => FINDING_BOND_OBSERVE_PATH,
            Self::ObserveReconciliation => FINDING_BOND_RECONCILE_PATH,
        }
    }
}

/// Minimum verified identity needed to re-read a bond observation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingBondObservationRequest {
    pub schema: String,
    pub operation: FindingBondObservationOperation,
    pub enforcement_body_ref: SignedBodyRef,
    pub bond_snapshot_body_ref: SignedBodyRef,
    pub enforcement_id: String,
    pub liability_key: String,
    pub chain_id: String,
    pub vault_contract: String,
    pub vault_id: String,
    pub block_number: u64,
    pub block_hash: String,
    pub operator_key_id: KeyId,
    pub finality_requirement: FindingFinalityRequirement,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingBondObservationResponse {
    pub schema: String,
    pub request_sha256: String,
    pub observation: FindingBondObservationRecheck,
}

#[derive(Debug, Error)]
pub enum FindingBondObservationSourceConfigError {
    #[error("remote bond observation URL is invalid")]
    InvalidUrl,
    #[error("remote bond observation bearer token is invalid")]
    InvalidBearerToken,
    #[error("remote bond observation namespace is invalid")]
    InvalidNamespace,
    #[error("remote bond observation timeout is invalid")]
    InvalidTimeout,
    #[error("remote bond observation egress policy is invalid")]
    InvalidEgressPolicy,
}

pub struct RemoteFindingBondObservationSourceConfig {
    base_url: String,
    bearer_token: Zeroizing<String>,
    tenant_egress_namespace: String,
    timeout: Duration,
}

impl fmt::Debug for RemoteFindingBondObservationSourceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteFindingBondObservationSourceConfig")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"[REDACTED]")
            .field("tenant_egress_namespace", &self.tenant_egress_namespace)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl RemoteFindingBondObservationSourceConfig {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        tenant_egress_namespace: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, FindingBondObservationSourceConfigError> {
        let config = Self {
            base_url: base_url.into(),
            bearer_token: Zeroizing::new(bearer_token.into()),
            tenant_egress_namespace: tenant_egress_namespace.into(),
            timeout,
        };
        config.endpoint_and_contract()?;
        Ok(config)
    }

    fn endpoint_and_contract(
        &self,
    ) -> Result<(reqwest::Url, HttpEgressContract), FindingBondObservationSourceConfigError> {
        let endpoint = reqwest::Url::parse(&self.base_url)
            .map_err(|_| FindingBondObservationSourceConfigError::InvalidUrl)?;
        if self.base_url.len() > 4096
            || endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.cannot_be_a_base()
        {
            return Err(FindingBondObservationSourceConfigError::InvalidUrl);
        }
        if !valid_bearer_token(&self.bearer_token) || self.bearer_token.len() > 16 * 1024 {
            return Err(FindingBondObservationSourceConfigError::InvalidBearerToken);
        }
        if !valid_namespace(&self.tenant_egress_namespace) {
            return Err(FindingBondObservationSourceConfigError::InvalidNamespace);
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(120) {
            return Err(FindingBondObservationSourceConfigError::InvalidTimeout);
        }
        let host = endpoint
            .host_str()
            .ok_or(FindingBondObservationSourceConfigError::InvalidUrl)?;
        let normalized_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]", host.to_ascii_lowercase())
        } else {
            host.trim_end_matches('.').to_ascii_lowercase()
        };
        let authority = endpoint.port().map_or(normalized_host.clone(), |port| {
            format!("{normalized_host}:{port}")
        });
        let contract = HttpEgressContract {
            tenant_egress_namespace: self.tenant_egress_namespace.clone(),
            allowed_schemes: BTreeSet::from(["https".to_owned()]),
            allowed_authority_set: BTreeSet::from([authority]),
            deny_loopback: true,
            deny_link_local: true,
            max_redirect_chain: 0,
            max_response_bytes: MAX_OBSERVATION_RESPONSE_BYTES as u64,
            private_network_allowances: Default::default(),
        };
        contract
            .validate_dispatchable_with_pinned_dns()
            .and_then(|()| contract.enforce_url(endpoint.as_str(), 0).map(|_| ()))
            .map_err(|_| FindingBondObservationSourceConfigError::InvalidEgressPolicy)?;
        Ok((endpoint, contract))
    }
}

fn valid_bearer_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    let unpadded_len = bytes
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(bytes.len());
    unpadded_len > 0
        && bytes[..unpadded_len].iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        && bytes[unpadded_len..].iter().all(|byte| *byte == b'=')
}

fn valid_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

trait FindingBondObservationTransport: Send + Sync {
    fn post(
        &self,
        operation: FindingBondObservationOperation,
        body: &[u8],
    ) -> Result<Vec<u8>, SettlementError>;
}

struct HttpsFindingBondObservationTransport {
    http: RemoteJsonClient,
}

impl HttpsFindingBondObservationTransport {
    fn with_lookup(
        config: RemoteFindingBondObservationSourceConfig,
        lookup: ContractLookup,
    ) -> Result<Self, FindingBondObservationSourceConfigError> {
        let (_, contract) = config.endpoint_and_contract()?;
        let http = RemoteJsonClient::new(
            contract,
            &config.base_url,
            &config.bearer_token,
            config.timeout,
            lookup,
        )
        .map_err(|_| FindingBondObservationSourceConfigError::InvalidEgressPolicy)?;
        Ok(Self { http })
    }
}

impl FindingBondObservationTransport for HttpsFindingBondObservationTransport {
    fn post(
        &self,
        operation: FindingBondObservationOperation,
        body: &[u8],
    ) -> Result<Vec<u8>, SettlementError> {
        if body.len() > MAX_OBSERVATION_REQUEST_BYTES {
            return Err(SettlementError::InvalidInput(
                "remote bond observation request exceeds its bound".to_owned(),
            ));
        }
        let response = self
            .http
            .post_json(operation.path(), body)
            .map_err(|error| {
                if remote_http::unreachable(&error) {
                    SettlementError::Rpc(format!("remote bond observation unavailable: {error}"))
                } else {
                    SettlementError::Verification(format!(
                        "remote bond observation egress refused: {error}"
                    ))
                }
            })?;
        let status = response.status();
        if !(200..300).contains(&status) {
            return Err(SettlementError::Rpc(format!(
                "remote bond observation returned HTTP {status}"
            )));
        }
        if remote_http::media_type(&response) != Some("application/json") {
            return Err(SettlementError::Verification(
                "remote bond observation media type is invalid".to_owned(),
            ));
        }
        Ok(response.body().to_vec())
    }
}

pub struct RemoteFindingBondObservationSource {
    transport: Arc<dyn FindingBondObservationTransport>,
}

impl fmt::Debug for RemoteFindingBondObservationSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteFindingBondObservationSource")
            .finish_non_exhaustive()
    }
}

impl RemoteFindingBondObservationSource {
    pub fn new(
        config: RemoteFindingBondObservationSourceConfig,
    ) -> Result<Self, FindingBondObservationSourceConfigError> {
        Ok(Self {
            transport: Arc::new(HttpsFindingBondObservationTransport::with_lookup(
                config,
                system_lookup(),
            )?),
        })
    }

    fn execute(
        &self,
        operation: FindingBondObservationOperation,
        verified: &VerifiedFindingEnforcement,
    ) -> Result<FindingBondObservationRecheck, SettlementError> {
        let request = request_for(operation, verified);
        let request_bytes = canonical_json_bytes(&request).map_err(|_| {
            SettlementError::Serialization(
                "remote bond observation request canonicalization failed".to_owned(),
            )
        })?;
        if request_bytes.len() > MAX_OBSERVATION_REQUEST_BYTES {
            return Err(SettlementError::InvalidInput(
                "remote bond observation request exceeds its bound".to_owned(),
            ));
        }
        let request_sha256 = sha256_hex(&request_bytes);
        let response = self.transport.post(operation, &request_bytes)?;
        decode_response(&request_sha256, &response)
    }
}

impl FindingBondObservationSource for RemoteFindingBondObservationSource {
    fn observe(
        &self,
        verified: &VerifiedFindingEnforcement,
    ) -> Result<FindingBondObservationRecheck, SettlementError> {
        self.execute(FindingBondObservationOperation::Observe, verified)
    }

    fn observe_reconciliation(
        &self,
        reconciled: &ReconciledFindingEnforcement,
    ) -> Result<FindingBondObservationRecheck, SettlementError> {
        self.execute(
            FindingBondObservationOperation::ObserveReconciliation,
            reconciled.verified(),
        )
    }
}

fn request_for(
    operation: FindingBondObservationOperation,
    verified: &VerifiedFindingEnforcement,
) -> FindingBondObservationRequest {
    let enforcement = verified.enforcement();
    let snapshot = verified.snapshot();
    FindingBondObservationRequest {
        schema: FINDING_BOND_OBSERVATION_REQUEST_SCHEMA.to_owned(),
        operation,
        enforcement_body_ref: verified.enforcement_body_ref(),
        bond_snapshot_body_ref: verified.bond_snapshot_body_ref(),
        enforcement_id: enforcement.enforcement_id.clone(),
        liability_key: enforcement.liability_key.clone(),
        chain_id: snapshot.chain_id.clone(),
        vault_contract: snapshot.vault_contract.clone(),
        vault_id: snapshot.vault_id.clone(),
        block_number: snapshot.block_number,
        block_hash: snapshot.block_hash.clone(),
        operator_key_id: snapshot.operator_key_id,
        finality_requirement: verified.finality_requirement(),
    }
}

fn decode_response(
    request_sha256: &str,
    bytes: &[u8],
) -> Result<FindingBondObservationRecheck, SettlementError> {
    let response: FindingBondObservationResponse =
        crate::input::canonical(bytes, MAX_OBSERVATION_RESPONSE_BYTES)?;
    if response.schema != FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA
        || response.request_sha256 != request_sha256
        || !valid_observation(&response.observation)
    {
        return Err(SettlementError::Verification(
            "remote bond observation response binding is invalid".to_owned(),
        ));
    }
    Ok(response.observation)
}

fn valid_observation(observation: &FindingBondObservationRecheck) -> bool {
    observation
        .block_hash
        .as_deref()
        .is_none_or(valid_chain_hash)
        && observation.operator_key_id != KeyId::from_bytes([0; 32])
        && match observation.observed_finality {
            FindingObservedFinality::Finalized => true,
            FindingObservedFinality::Confirmations { depth } => {
                (1..=super::verify::MAX_FINALITY_DEPTH).contains(&depth)
            }
        }
}

fn valid_chain_hash(value: &str) -> bool {
    let value = value.strip_prefix("0x").unwrap_or(value);
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding_enforcement::remote_http_tests::{
        ok_json, plaintext_client, rotating_lookup, serve, METADATA,
    };
    use chio_egress_contract::ContractLookup;
    use std::sync::atomic::Ordering;

    fn observation() -> FindingBondObservationRecheck {
        FindingBondObservationRecheck {
            block_hash: Some("a".repeat(64)),
            observed_finality: FindingObservedFinality::Confirmations { depth: 12 },
            operator_key_id: KeyId::from_bytes([0xbb; 32]),
        }
    }

    #[test]
    fn response_is_canonical_and_request_bound() {
        let response = FindingBondObservationResponse {
            schema: FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA.to_owned(),
            request_sha256: "c".repeat(64),
            observation: observation(),
        };
        let bytes = canonical_json_bytes(&response).unwrap_or_default();
        assert!(decode_response(&"c".repeat(64), &bytes).is_ok());
        assert!(decode_response(&"d".repeat(64), &bytes).is_err());

        let noncanonical = serde_json::to_string_pretty(&response).unwrap_or_default();
        assert!(decode_response(&"c".repeat(64), noncanonical.as_bytes()).is_err());
    }

    #[test]
    fn response_rejects_malformed_chain_state() {
        let mut invalid = observation();
        invalid.operator_key_id = KeyId::from_bytes([0; 32]);
        assert!(!valid_observation(&invalid));
        let mut invalid = observation();
        invalid.block_hash = Some("0xABC".to_owned());
        assert!(!valid_observation(&invalid));
        for depth in [0, 1 << 53] {
            let mut invalid = observation();
            invalid.observed_finality = FindingObservedFinality::Confirmations { depth };
            assert!(!valid_observation(&invalid));
        }
    }

    #[test]
    fn response_requires_explicit_nullable_block_and_closed_operator_terms() -> Result<(), String> {
        let digest = "c".repeat(64);
        let read = |observation: serde_json::Value| -> Result<bool, String> {
            let value = serde_json::json!({
                "schema": FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA,
                "requestSha256": digest,
                "observation": observation,
            });
            let bytes = canonical_json_bytes(&value).map_err(|e| e.to_string())?;
            Ok(decode_response(&digest, &bytes).is_ok())
        };
        let mut current = observation();
        current.block_hash = None;
        current.observed_finality = FindingObservedFinality::Finalized;
        let wire = serde_json::to_value(&current).map_err(|e| e.to_string())?;
        assert!(read(wire.clone())?);
        for name in [
            "operatorActive",
            "identityRegistryRecord",
            "operatorKeyEpoch",
            "operatorKeyHash",
        ] {
            let mut changed = wire.clone();
            changed
                .as_object_mut()
                .ok_or("observation object")?
                .insert(name.into(), serde_json::Value::Null);
            assert!(!read(changed)?, "{name}");
        }
        for name in ["operatorKeyId", "blockHash", "observedFinality"] {
            let mut missing = wire.clone();
            missing
                .as_object_mut()
                .ok_or("observation object")?
                .remove(name);
            assert!(!read(missing)?, "{name}");
        }
        for invalid in [
            "B".repeat(64),
            format!("0x{}", "b".repeat(64)),
            "0".repeat(64),
        ] {
            let mut changed = wire.clone();
            changed
                .as_object_mut()
                .ok_or("observation object")?
                .insert("operatorKeyId".into(), invalid.into());
            assert!(!read(changed)?);
        }
        let positional = serde_json::json!([null, "finalized", "b".repeat(64)]);
        assert!(
            serde_json::from_value::<FindingBondObservationRecheck>(positional.clone()).is_err()
        );
        assert!(!read(positional)?);
        Ok(())
    }

    #[test]
    fn transport_resolves_and_checks_the_observer_name_for_each_post() -> Result<(), String> {
        let (served, server) = serve(vec![ok_json("{}")])?;
        let metadata = METADATA.parse().map_err(|_| "address")?;
        let (lookup, lookups) = rotating_lookup(served, metadata);
        let transport = HttpsFindingBondObservationTransport {
            http: plaintext_client("observer.example", lookup)?,
        };

        let body = transport
            .post(FindingBondObservationOperation::Observe, b"{}")
            .map_err(|error| error.to_string())?;
        let refused = transport.post(
            FindingBondObservationOperation::ObserveReconciliation,
            b"{}",
        );

        assert_eq!(body, b"{}");
        assert!(
            matches!(
                &refused,
                Err(SettlementError::Verification(message))
                    if message == "remote bond observation egress refused: link-local egress target denied: observer.example resolved to 169.254.169.254"
            ),
            "{refused:?}"
        );
        assert_eq!(lookups.load(Ordering::SeqCst), 2);
        let request = server
            .join()
            .map_err(|_| "server panicked")?
            .concat()
            .to_ascii_lowercase();
        assert!(
            request.starts_with("post /v1/finding-bond-observations/observe "),
            "{request}"
        );
        Ok(())
    }

    #[test]
    fn configured_observer_refuses_a_loopback_answer() -> Result<(), String> {
        let config = RemoteFindingBondObservationSourceConfig::new(
            "https://observer.example/api",
            "token",
            "tenant:one",
            Duration::from_secs(5),
        )
        .map_err(|error| error.to_string())?;
        let loopback = ContractLookup::new(|_host: &str, port: u16| {
            Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))])
        });
        let transport = HttpsFindingBondObservationTransport::with_lookup(config, loopback)
            .map_err(|error| error.to_string())?;

        let refused = transport.post(FindingBondObservationOperation::Observe, b"{}");

        assert!(
            matches!(
                &refused,
                Err(SettlementError::Verification(message))
                    if message == "remote bond observation egress refused: loopback egress target denied: observer.example resolved to 127.0.0.1"
            ),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn configuration_rejects_cleartext_credentials_and_invalid_secrets() {
        assert!(RemoteFindingBondObservationSourceConfig::new(
            "http://observer.example",
            "secret",
            "tenant:one",
            Duration::from_secs(5),
        )
        .is_err());
        assert!(RemoteFindingBondObservationSourceConfig::new(
            "https://user@observer.example",
            "secret",
            "tenant:one",
            Duration::from_secs(5),
        )
        .is_err());
        assert!(RemoteFindingBondObservationSourceConfig::new(
            "https://observer.example",
            "bad token",
            "tenant:one",
            Duration::from_secs(5),
        )
        .is_err());
    }

    #[test]
    fn remote_wire_values_conform_to_registered_schemas() -> Result<(), String> {
        let request = FindingBondObservationRequest {
            schema: FINDING_BOND_OBSERVATION_REQUEST_SCHEMA.to_owned(),
            operation: FindingBondObservationOperation::Observe,
            enforcement_body_ref: SignedBodyRef::from_hex(&"1".repeat(64))
                .map_err(|e| e.to_string())?,
            bond_snapshot_body_ref: SignedBodyRef::from_hex(&"2".repeat(64))
                .map_err(|e| e.to_string())?,
            enforcement_id: "3".repeat(64),
            liability_key: "4".repeat(64),
            chain_id: "eip155:1".to_owned(),
            vault_contract: "0x1000000000000000000000000000000000000001".to_owned(),
            vault_id: "5".repeat(64),
            block_number: 100,
            block_hash: "6".repeat(64),
            operator_key_id: KeyId::from_bytes([0xbb; 32]),
            finality_requirement: FindingFinalityRequirement::Confirmations { min_depth: 12 },
        };
        validate_schema(
            "bond-observation-request.schema.json",
            &serde_json::to_value(request).map_err(|error| error.to_string())?,
        )?;

        let response = FindingBondObservationResponse {
            schema: FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA.to_owned(),
            request_sha256: "8".repeat(64),
            observation: observation(),
        };
        let response_value = serde_json::to_value(response).map_err(|error| error.to_string())?;
        validate_schema("bond-observation-response.schema.json", &response_value)?;
        let mut unknown = response_value;
        unknown["unknown"] = serde_json::json!(true);
        assert!(validate_schema("bond-observation-response.schema.json", &unknown).is_err());
        Ok(())
    }

    fn validate_schema(name: &str, value: &serde_json::Value) -> Result<(), String> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/schemas/chio-finding/v1")
            .join(name);
        let schema = chio_spec_validate::load_json(&path).map_err(|error| error.to_string())?;
        chio_spec_validate::validate_value(&path, &schema, &path, value)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod original_input_tests {
    use super::*;
    #[test]
    fn original_observation_failure_preserves_native_source() {
        let error = match decode_response(
            &"a".repeat(64),
            br#"{"private-marker":1,"private-marker":2}"#,
        ) {
            Err(error) => error,
            Ok(_) => panic!("ambiguous observation accepted"),
        };
        assert!(std::error::Error::source(&error).is_some());
        assert!(!format!("{error:?} {error}").contains("private-marker"));
    }
}
