use std::path::Path;

use crate::enterprise_federation::CertificationDiscoveryNetwork;
use crate::CliError;

use super::commands::certification_resolution_label;
use super::helpers::{
    load_signed_certification_check, require_certification_discovery_path, unix_now,
};
use super::schema::{
    CERTIFICATION_CONSUMPTION_POLICY_PROFILE_V1, CERTIFICATION_PUBLIC_SEARCH_SCHEMA,
    CERTIFICATION_PUBLIC_TRANSPARENCY_SCHEMA,
};
use super::types::{
    CertificationConsumptionPeerDecision, CertificationConsumptionRequest,
    CertificationConsumptionResponse, CertificationDiscoveryError,
    CertificationDiscoveryPeerResult, CertificationDiscoveryResponse, CertificationDisputeState,
    CertificationMarketplaceSearchQuery, CertificationMarketplaceTransparencyQuery,
    CertificationNetworkPublishPeerResult, CertificationNetworkPublishRequest,
    CertificationNetworkPublishResponse, CertificationPublicSearchResponse,
    CertificationResolutionState, CertificationTransparencyResponse, CertificationVerdict,
    SignedCertificationCheck,
};
use super::validators::validate_public_certification_metadata;
use super::verify::{
    certification_artifact_id, verify_certification_registry_entry,
    verify_signed_certification_check, TrustedCertificationKeys,
};

pub fn discover_certifications_across_network(
    network: &CertificationDiscoveryNetwork,
    tool_server_id: &str,
) -> Result<CertificationDiscoveryResponse, crate::CliError> {
    let clock_now = unix_now()?;
    let mut peers = Vec::new();
    let mut reachable_count = 0;
    let mut active_count = 0;
    let mut revoked_count = 0;
    let mut superseded_count = 0;
    let mut not_found_count = 0;

    for operator in network.validated_operators() {
        match crate::trust_control::service_runtime::public_registry::resolve_public_certification_metadata(&operator.registry_url) {
            Ok(metadata) => match validate_public_certification_metadata(
                &metadata,
                Some(&operator.registry_url),
                clock_now,
            ) {
                Ok(()) => {
                    reachable_count += 1;
                    match crate::trust_control::service_runtime::public_registry::resolve_public_certification(
                        &operator.registry_url,
                        tool_server_id,
                    ) {
                        Ok(resolution) => {
                            match resolution.state {
                                CertificationResolutionState::Active => active_count += 1,
                                CertificationResolutionState::Revoked => revoked_count += 1,
                                CertificationResolutionState::Superseded => superseded_count += 1,
                                CertificationResolutionState::NotFound => not_found_count += 1,
                            }
                            peers.push(CertificationDiscoveryPeerResult {
                                operator_id: operator.operator_id.clone(),
                                operator_name: operator.operator_name.clone(),
                                registry_url: operator.registry_url.clone(),
                                reachable: true,
                                metadata: Some(metadata),
                                metadata_valid: true,
                                error: None,
                                resolution: Some(resolution),
                            });
                        }
                        Err(error) => peers.push(CertificationDiscoveryPeerResult {
                            operator_id: operator.operator_id.clone(),
                            operator_name: operator.operator_name.clone(),
                            registry_url: operator.registry_url.clone(),
                            reachable: true,
                            metadata: Some(metadata),
                            metadata_valid: true,
                            error: Some(error.to_string()),
                            resolution: None,
                        }),
                    }
                }
                Err(error) => peers.push(CertificationDiscoveryPeerResult {
                    operator_id: operator.operator_id.clone(),
                    operator_name: operator.operator_name.clone(),
                    registry_url: operator.registry_url.clone(),
                    reachable: true,
                    metadata: Some(metadata),
                    metadata_valid: false,
                    error: Some(error.to_string()),
                    resolution: None,
                }),
            },
            Err(error) => peers.push(CertificationDiscoveryPeerResult {
                operator_id: operator.operator_id.clone(),
                operator_name: operator.operator_name.clone(),
                registry_url: operator.registry_url.clone(),
                reachable: false,
                metadata: None,
                metadata_valid: false,
                error: Some(error.to_string()),
                resolution: None,
            }),
        }
    }

    Ok(CertificationDiscoveryResponse {
        tool_server_id: tool_server_id.to_string(),
        peer_count: peers.len(),
        reachable_count,
        active_count,
        revoked_count,
        superseded_count,
        not_found_count,
        peers,
    })
}

fn selected_network_operators<'a>(
    network: &'a CertificationDiscoveryNetwork,
    operator_ids: &[String],
) -> Result<Vec<&'a crate::enterprise_federation::CertificationDiscoveryOperator>, CliError> {
    if operator_ids.is_empty() {
        return Ok(network.validated_operators().collect());
    }
    let mut operators = Vec::new();
    for operator_id in operator_ids {
        let operator = network.validated_operator(operator_id).ok_or_else(|| {
            CliError::attest_error(format!(
                "certification discovery operator `{operator_id}` was not found or is invalid"
            ))
        })?;
        operators.push(operator);
    }
    Ok(operators)
}

fn parse_operator_ids_csv(operator_ids: Option<&str>) -> Vec<String> {
    operator_ids
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn search_public_certifications_across_network(
    network: &CertificationDiscoveryNetwork,
    query: &CertificationMarketplaceSearchQuery,
) -> Result<CertificationPublicSearchResponse, crate::CliError> {
    let clock_now = unix_now()?;
    let mut results = Vec::new();
    let mut errors = Vec::new();
    let mut reachable_count = 0;
    let operator_ids = parse_operator_ids_csv(query.operator_ids.as_deref());
    let operators = match selected_network_operators(network, &operator_ids) {
        Ok(operators) => operators,
        Err(error) => {
            return Ok(CertificationPublicSearchResponse {
                schema: CERTIFICATION_PUBLIC_SEARCH_SCHEMA.to_string(),
                generated_at: clock_now,
                peer_count: 0,
                reachable_count: 0,
                count: 0,
                results: Vec::new(),
                errors: vec![CertificationDiscoveryError {
                    operator_id: "selection".to_string(),
                    operator_name: None,
                    registry_url: String::new(),
                    error: error.to_string(),
                }],
            });
        }
    };
    let peer_count = operators.len();
    for operator in operators {
        match crate::trust_control::service_runtime::public_registry::resolve_public_certification_metadata(&operator.registry_url) {
            Ok(metadata) => match validate_public_certification_metadata(
                &metadata,
                Some(&operator.registry_url),
                clock_now,
            ) {
                Ok(()) => match crate::trust_control::service_runtime::public_registry::search_public_certifications(
                    &operator.registry_url,
                    &query.filters,
                ) {
                    Ok(response) => {
                        reachable_count += 1;
                        results.extend(response.results);
                    }
                    Err(error) => errors.push(CertificationDiscoveryError {
                        operator_id: operator.operator_id.clone(),
                        operator_name: operator.operator_name.clone(),
                        registry_url: operator.registry_url.clone(),
                        error: error.to_string(),
                    }),
                },
                Err(error) => {
                    reachable_count += 1;
                    errors.push(CertificationDiscoveryError {
                        operator_id: operator.operator_id.clone(),
                        operator_name: operator.operator_name.clone(),
                        registry_url: operator.registry_url.clone(),
                        error: error.to_string(),
                    });
                }
            },
            Err(error) => errors.push(CertificationDiscoveryError {
                operator_id: operator.operator_id.clone(),
                operator_name: operator.operator_name.clone(),
                registry_url: operator.registry_url.clone(),
                error: error.to_string(),
            }),
        }
    }
    results.sort_by(|left, right| {
        left.publisher
            .publisher_id
            .cmp(&right.publisher.publisher_id)
            .then(left.entry.tool_server_id.cmp(&right.entry.tool_server_id))
            .then(right.entry.published_at.cmp(&left.entry.published_at))
            .then(left.entry.artifact_id.cmp(&right.entry.artifact_id))
    });
    Ok(CertificationPublicSearchResponse {
        schema: CERTIFICATION_PUBLIC_SEARCH_SCHEMA.to_string(),
        generated_at: clock_now,
        peer_count,
        reachable_count,
        count: results.len(),
        results,
        errors,
    })
}

pub fn transparency_public_certifications_across_network(
    network: &CertificationDiscoveryNetwork,
    query: &CertificationMarketplaceTransparencyQuery,
) -> Result<CertificationTransparencyResponse, crate::CliError> {
    let clock_now = unix_now()?;
    let mut events = Vec::new();
    let mut errors = Vec::new();
    let mut reachable_count = 0;
    let operator_ids = parse_operator_ids_csv(query.operator_ids.as_deref());
    let operators = match selected_network_operators(network, &operator_ids) {
        Ok(operators) => operators,
        Err(error) => {
            return Ok(CertificationTransparencyResponse {
                schema: CERTIFICATION_PUBLIC_TRANSPARENCY_SCHEMA.to_string(),
                generated_at: clock_now,
                peer_count: 0,
                reachable_count: 0,
                count: 0,
                events: Vec::new(),
                errors: vec![CertificationDiscoveryError {
                    operator_id: "selection".to_string(),
                    operator_name: None,
                    registry_url: String::new(),
                    error: error.to_string(),
                }],
            });
        }
    };
    let peer_count = operators.len();
    for operator in operators {
        match crate::trust_control::service_runtime::public_registry::resolve_public_certification_metadata(&operator.registry_url) {
            Ok(metadata) => match validate_public_certification_metadata(
                &metadata,
                Some(&operator.registry_url),
                clock_now,
            ) {
                Ok(()) => match crate::trust_control::service_runtime::public_registry::resolve_public_certification_transparency(
                    &operator.registry_url,
                    &query.filters,
                ) {
                    Ok(response) => {
                        reachable_count += 1;
                        events.extend(response.events);
                    }
                    Err(error) => errors.push(CertificationDiscoveryError {
                        operator_id: operator.operator_id.clone(),
                        operator_name: operator.operator_name.clone(),
                        registry_url: operator.registry_url.clone(),
                        error: error.to_string(),
                    }),
                },
                Err(error) => {
                    reachable_count += 1;
                    errors.push(CertificationDiscoveryError {
                        operator_id: operator.operator_id.clone(),
                        operator_name: operator.operator_name.clone(),
                        registry_url: operator.registry_url.clone(),
                        error: error.to_string(),
                    });
                }
            },
            Err(error) => errors.push(CertificationDiscoveryError {
                operator_id: operator.operator_id.clone(),
                operator_name: operator.operator_name.clone(),
                registry_url: operator.registry_url.clone(),
                error: error.to_string(),
            }),
        }
    }
    events.sort_by(|left, right| {
        left.observed_at
            .cmp(&right.observed_at)
            .then(
                left.publisher
                    .publisher_id
                    .cmp(&right.publisher.publisher_id),
            )
            .then(left.artifact_id.cmp(&right.artifact_id))
    });
    Ok(CertificationTransparencyResponse {
        schema: CERTIFICATION_PUBLIC_TRANSPARENCY_SCHEMA.to_string(),
        generated_at: clock_now,
        peer_count,
        reachable_count,
        count: events.len(),
        events,
        errors,
    })
}

/// Decides, per operator, whether its current listing for the requested
/// tool server is admitted. A listing is admitted only when its check is
/// signed by one of the `trusted` keys and binds to the listed entry; a
/// signature that verifies only under the check's own key admits nothing.
pub fn consume_public_certification_across_network(
    network: &CertificationDiscoveryNetwork,
    request: &CertificationConsumptionRequest,
    trusted: &TrustedCertificationKeys,
) -> Result<CertificationConsumptionResponse, crate::CliError> {
    let clock_now = unix_now()?;
    let mut decisions = Vec::new();
    let mut admitted_artifact_ids = Vec::new();
    let operators = match selected_network_operators(network, &request.operator_ids) {
        Ok(operators) => operators,
        Err(error) => {
            return Ok(CertificationConsumptionResponse {
                policy_profile: CERTIFICATION_CONSUMPTION_POLICY_PROFILE_V1.to_string(),
                tool_server_id: request.tool_server_id.clone(),
                admitted_count: 0,
                rejected_count: 1,
                admitted_artifact_ids: Vec::new(),
                decisions: vec![CertificationConsumptionPeerDecision {
                    operator_id: "selection".to_string(),
                    operator_name: None,
                    registry_url: String::new(),
                    accepted: false,
                    metadata_valid: false,
                    reasons: vec![error.to_string()],
                    resolution: None,
                }],
            });
        }
    };
    for operator in operators {
        let mut decision = CertificationConsumptionPeerDecision {
            operator_id: operator.operator_id.clone(),
            operator_name: operator.operator_name.clone(),
            registry_url: operator.registry_url.clone(),
            accepted: false,
            metadata_valid: false,
            reasons: Vec::new(),
            resolution: None,
        };
        match crate::trust_control::service_runtime::public_registry::resolve_public_certification_metadata(&operator.registry_url) {
            Ok(metadata) => match validate_public_certification_metadata(
                &metadata,
                Some(&operator.registry_url),
                clock_now,
            ) {
                Ok(()) => {
                    decision.metadata_valid = true;
                    match crate::trust_control::service_runtime::public_registry::resolve_public_certification(
                        &operator.registry_url,
                        &request.tool_server_id,
                    ) {
                        Ok(resolution) => {
                            decision.resolution = Some(resolution.clone());
                            let mut accepted = true;
                            if resolution.state != CertificationResolutionState::Active {
                                accepted = false;
                                decision.reasons.push(format!(
                                    "current listing state is {}",
                                    match resolution.state {
                                        CertificationResolutionState::Active => "active",
                                        CertificationResolutionState::Superseded => "superseded",
                                        CertificationResolutionState::Revoked => "revoked",
                                        CertificationResolutionState::NotFound => "not-found",
                                    }
                                ));
                            }
                            let Some(current) = resolution.current else {
                                decision.reasons.push(
                                    "no current certification artifact is available".to_string(),
                                );
                                decisions.push(decision);
                                continue;
                            };
                            if let Err(error) =
                                verify_signed_certification_check(&current.artifact, trusted)
                                    .and_then(|()| verify_certification_registry_entry(&current))
                            {
                                accepted = false;
                                decision.reasons.push(error.to_string());
                            }
                            if current.verdict != CertificationVerdict::Pass {
                                accepted = false;
                                decision
                                    .reasons
                                    .push("current certification verdict is not pass".to_string());
                            }
                            if let Some(dispute) = current.dispute.as_ref() {
                                if matches!(
                                    dispute.state,
                                    CertificationDisputeState::Open
                                        | CertificationDisputeState::UnderReview
                                ) {
                                    accepted = false;
                                    decision.reasons.push(format!(
                                        "current certification is disputed ({})",
                                        dispute.state.label()
                                    ));
                                }
                            }
                            if !request.allowed_criteria_profiles.is_empty()
                                && !request.allowed_criteria_profiles.iter().any(|profile| {
                                    profile == &current.artifact.body.criteria_profile
                                })
                            {
                                accepted = false;
                                decision.reasons.push(format!(
                                    "criteria profile `{}` is not allowed by consumption policy",
                                    current.artifact.body.criteria_profile
                                ));
                            }
                            if !request.allowed_evidence_profiles.is_empty()
                                && !request.allowed_evidence_profiles.iter().any(|profile| {
                                    profile == &current.artifact.body.evidence.evidence_profile
                                })
                            {
                                accepted = false;
                                decision.reasons.push(format!(
                                    "evidence profile `{}` is not allowed by consumption policy",
                                    current.artifact.body.evidence.evidence_profile
                                ));
                            }
                            if accepted {
                                admitted_artifact_ids.push(current.artifact_id.clone());
                                decision.accepted = true;
                            }
                        }
                        Err(error) => decision.reasons.push(error.to_string()),
                    }
                }
                Err(error) => decision.reasons.push(error.to_string()),
            },
            Err(error) => decision.reasons.push(error.to_string()),
        }
        decisions.push(decision);
    }
    let admitted_count = decisions
        .iter()
        .filter(|decision| decision.accepted)
        .count();
    let rejected_count = decisions.len().saturating_sub(admitted_count);
    Ok(CertificationConsumptionResponse {
        policy_profile: CERTIFICATION_CONSUMPTION_POLICY_PROFILE_V1.to_string(),
        tool_server_id: request.tool_server_id.clone(),
        admitted_count,
        rejected_count,
        admitted_artifact_ids,
        decisions,
    })
}

/// Fans `artifact` out to the selected operators once its signer is one of
/// the `trusted` keys. A refused check contacts no operator.
pub fn publish_certification_across_network(
    network: &CertificationDiscoveryNetwork,
    artifact: &SignedCertificationCheck,
    operator_ids: &[String],
    trusted: &TrustedCertificationKeys,
) -> Result<CertificationNetworkPublishResponse, CliError> {
    verify_signed_certification_check(artifact, trusted)?;
    let artifact_id = certification_artifact_id(artifact)?;
    let mut operators = Vec::new();
    if operator_ids.is_empty() {
        operators.extend(network.validated_operators().cloned());
    } else {
        for operator_id in operator_ids {
            let operator = network.validated_operator(operator_id).ok_or_else(|| {
                CliError::attest_error(format!(
                    "certification discovery operator `{operator_id}` was not found or is invalid"
                ))
            })?;
            operators.push(operator.clone());
        }
    }

    let mut results = Vec::new();
    let mut success_count = 0;
    for operator in operators {
        let mut result = CertificationNetworkPublishPeerResult {
            operator_id: operator.operator_id.clone(),
            operator_name: operator.operator_name.clone(),
            registry_url: operator.registry_url.clone(),
            published: false,
            error: None,
            entry: None,
        };

        if !operator.allow_publish {
            result.error = Some("operator is not configured for publish fan-out".to_string());
            results.push(result);
            continue;
        }
        let Some(token) = operator.control_token.as_deref() else {
            result.error = Some("operator is missing control_token".to_string());
            results.push(result);
            continue;
        };

        match crate::trust_control::service_runtime::client::build_client(
            &operator.registry_url,
            token,
        )
        .and_then(|client| client.publish_certification(artifact))
        {
            Ok(entry) => {
                success_count += 1;
                result.published = true;
                result.entry = Some(entry);
            }
            Err(error) => result.error = Some(error.to_string()),
        }
        results.push(result);
    }

    Ok(CertificationNetworkPublishResponse {
        artifact_id,
        tool_server_id: artifact.body.target.tool_server_id.clone(),
        peer_count: results.len(),
        success_count,
        results,
    })
}

#[allow(
    clippy::print_stdout,
    reason = "This CLI command emits its requested report to standard output."
)]
pub fn cmd_certify_registry_discover(
    tool_server_id: &str,
    discovery_path: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let response = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .discover_certification(tool_server_id)?
    } else {
        let path = require_certification_discovery_path(discovery_path)?;
        let network = CertificationDiscoveryNetwork::load(path)?;
        discover_certifications_across_network(&network, tool_server_id)?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("tool_server_id: {}", response.tool_server_id);
        println!("peer_count:     {}", response.peer_count);
        println!("reachable:      {}", response.reachable_count);
        println!("active:         {}", response.active_count);
        println!("revoked:        {}", response.revoked_count);
        println!("superseded:     {}", response.superseded_count);
        println!("not_found:      {}", response.not_found_count);
        for peer in response.peers {
            match peer.resolution {
                Some(resolution) => println!(
                    "- {} state={} registry={}",
                    peer.operator_id,
                    certification_resolution_label(resolution.state),
                    peer.registry_url
                ),
                None => println!(
                    "- {} error={} registry={}",
                    peer.operator_id,
                    peer.error.unwrap_or_else(|| "unknown".to_string()),
                    peer.registry_url
                ),
            }
        }
    }
    Ok(())
}

/// With `control_url` the service's own trusted set decides and `trusted`
/// is not consulted; otherwise `trusted` decides before any operator is
/// contacted.
#[allow(
    clippy::print_stdout,
    reason = "This CLI command emits its requested report to standard output."
)]
pub fn cmd_certify_registry_publish_network(
    input: &Path,
    discovery_path: Option<&Path>,
    operator_ids: &[String],
    trusted: &TrustedCertificationKeys,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let response = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        let artifact: SignedCertificationCheck = crate::signed_input::read(input)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .publish_certification_network(&CertificationNetworkPublishRequest {
                artifact,
                operator_ids: operator_ids.to_vec(),
            })?
    } else {
        let artifact = load_signed_certification_check(input, trusted)?;
        let path = require_certification_discovery_path(discovery_path)?;
        let network = CertificationDiscoveryNetwork::load(path)?;
        publish_certification_across_network(&network, &artifact, operator_ids, trusted)?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("artifact_id:   {}", response.artifact_id);
        println!("tool_server:   {}", response.tool_server_id);
        println!("peer_count:    {}", response.peer_count);
        println!("success_count: {}", response.success_count);
        for result in response.results {
            if result.published {
                println!(
                    "- {} published registry={}",
                    result.operator_id, result.registry_url
                );
            } else {
                println!(
                    "- {} error={} registry={}",
                    result.operator_id,
                    result.error.unwrap_or_else(|| "unknown".to_string()),
                    result.registry_url
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use super::super::registry::test_fixtures::{
        artifact, artifact_signed_by, published_entry, trusted, untrusted_signer, Fallible,
        CHECKED_AT,
    };
    use super::super::schema::{
        CERTIFICATION_PUBLIC_METADATA_SCHEMA, CRITERIA_PROFILE_ALL_PASS_V1,
        EVIDENCE_PROFILE_CONFORMANCE_REPORT_BUNDLE_V1,
    };
    use super::super::types::{
        CertificationPublicMetadata, CertificationPublicPublisher, CertificationRegistryEntry,
        CertificationResolutionResponse, CertificationSupportedProfile,
    };
    use super::super::verify::{
        certification_pin_refusal, CERTIFICATION_SIGNER_UNTRUSTED,
        CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
    };
    use super::*;
    use crate::enterprise_federation::CertificationDiscoveryOperator;

    type TestResult = Fallible<()>;

    const TOOL_SERVER_ID: &str = "tool-server-network";

    /// A loopback listener that records whether anything dialed it.
    struct DialWatch {
        listener: TcpListener,
        url: String,
    }

    impl DialWatch {
        fn bind() -> Fallible<Self> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let url = format!("http://{}", listener.local_addr()?);
            Ok(Self { listener, url })
        }

        fn was_dialed(&self) -> Fallible<bool> {
            match self.listener.accept() {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
                Err(error) => Err(error.into()),
            }
        }
    }

    fn network_with(
        operator_id: &str,
        registry_url: &str,
        allow_publish: bool,
    ) -> CertificationDiscoveryNetwork {
        let mut network = CertificationDiscoveryNetwork::default();
        network.upsert(CertificationDiscoveryOperator {
            operator_id: operator_id.to_string(),
            registry_url: registry_url.to_string(),
            control_token: Some("operator-token".to_string()),
            allow_publish,
            ..CertificationDiscoveryOperator::default()
        });
        network
    }

    fn refused_network_publish(
        artifact: &SignedCertificationCheck,
        set: &TrustedCertificationKeys,
        identifier: &str,
    ) -> TestResult {
        let watch = DialWatch::bind()?;
        let network = network_with("alpha", &watch.url, true);
        let error = publish_certification_across_network(&network, artifact, &[], set)
            .err()
            .ok_or("an unpinned network publish must be refused")?;
        assert_eq!(
            certification_pin_refusal(&error),
            Some(identifier),
            "{error}"
        );
        assert!(
            !watch.was_dialed()?,
            "a refused publish contacted an operator"
        );
        Ok(())
    }

    #[test]
    fn network_publish_accepts_trusted_certifier() -> TestResult {
        let watch = DialWatch::bind()?;
        let network = network_with("alpha", &watch.url, false);
        let pinned = artifact(TOOL_SERVER_ID, 0)?;
        let response = publish_certification_across_network(&network, &pinned, &[], &trusted())?;
        assert_eq!(response.artifact_id, certification_artifact_id(&pinned)?);
        assert_eq!(response.peer_count, 1);
        assert_eq!(
            response.results[0].error.as_deref(),
            Some("operator is not configured for publish fan-out")
        );
        Ok(())
    }

    #[test]
    fn network_publish_refuses_untrusted_certifier() -> TestResult {
        refused_network_publish(
            &artifact_signed_by(TOOL_SERVER_ID, 0, &untrusted_signer())?,
            &trusted(),
            CERTIFICATION_SIGNER_UNTRUSTED,
        )
    }

    #[test]
    fn network_publish_refuses_when_no_certifier_is_trusted() -> TestResult {
        refused_network_publish(
            &artifact(TOOL_SERVER_ID, 0)?,
            &TrustedCertificationKeys::default(),
            CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED,
        )
    }

    /// A loopback public registry serving valid metadata and one active,
    /// passing resolution whose current entry is `current`.
    struct StubRegistry {
        url: String,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl StubRegistry {
        fn serve(current: CertificationRegistryEntry) -> Fallible<Self> {
            Self::serve_resolution(serde_json::to_value(CertificationResolutionResponse {
                tool_server_id: current.tool_server_id.clone(),
                state: CertificationResolutionState::Active,
                total_entries: 1,
                current: Some(current),
            })?)
        }

        /// As `serve`, answering resolve with `resolution` exactly.
        fn serve_resolution(resolution: serde_json::Value) -> Fallible<Self> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let url = format!("http://{}", listener.local_addr()?);
            let generated_at = unix_now()?;
            let metadata = serde_json::to_vec(&CertificationPublicMetadata {
                schema: CERTIFICATION_PUBLIC_METADATA_SCHEMA.to_string(),
                generated_at,
                expires_at: generated_at + 3_600,
                publisher: CertificationPublicPublisher {
                    publisher_id: url.clone(),
                    publisher_name: None,
                    registry_url: url.clone(),
                },
                public_resolve_path_template: format!(
                    "{url}/v1/public/certifications/resolve/{{tool_server_id}}"
                ),
                public_search_path: format!("{url}/v1/public/certifications/search"),
                public_transparency_path: format!("{url}/v1/public/certifications/transparency"),
                supported_profiles: vec![CertificationSupportedProfile {
                    criteria_profile: CRITERIA_PROFILE_ALL_PASS_V1.to_string(),
                    evidence_profile: EVIDENCE_PROFILE_CONFORMANCE_REPORT_BUNDLE_V1.to_string(),
                }],
                discovery_informational_only: true,
            })?;
            let resolution = serde_json::to_vec(&resolution)?;
            let shutdown = Arc::new(AtomicBool::new(false));
            let stop = Arc::clone(&shutdown);
            let handle = std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => answer(stream, &metadata, &resolution),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(Self {
                url,
                shutdown,
                handle: Some(handle),
            })
        }
    }

    impl Drop for StubRegistry {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn answer(mut stream: TcpStream, metadata: &[u8], resolution: &[u8]) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut request = [0_u8; 4096];
        let read = stream.read(&mut request).unwrap_or(0);
        let request = String::from_utf8_lossy(&request[..read]);
        let (status, body) = if request.starts_with("GET /v1/public/certifications/metadata ") {
            ("200 OK", metadata)
        } else if request.starts_with("GET /v1/public/certifications/resolve/") {
            ("200 OK", resolution)
        } else {
            ("404 Not Found", &b"{}"[..])
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body);
    }

    /// Consumes the stub's listing under `set` and returns the response.
    fn consume_under(
        current: CertificationRegistryEntry,
        set: &TrustedCertificationKeys,
    ) -> Fallible<CertificationConsumptionResponse> {
        consume_from(StubRegistry::serve(current)?, set)
    }

    fn consume_from(
        registry: StubRegistry,
        set: &TrustedCertificationKeys,
    ) -> Fallible<CertificationConsumptionResponse> {
        let network = network_with("alpha", &registry.url, false);
        let request = CertificationConsumptionRequest {
            tool_server_id: TOOL_SERVER_ID.to_string(),
            operator_ids: Vec::new(),
            allowed_criteria_profiles: Vec::new(),
            allowed_evidence_profiles: Vec::new(),
        };
        Ok(consume_public_certification_across_network(
            &network, &request, set,
        )?)
    }

    fn assert_not_admitted(response: &CertificationConsumptionResponse, identifier: &str) {
        assert_eq!(response.admitted_count, 0);
        assert!(response.admitted_artifact_ids.is_empty());
        assert_eq!(response.decisions.len(), 1);
        let decision = &response.decisions[0];
        assert!(decision.metadata_valid, "{decision:?}");
        assert!(!decision.accepted, "{decision:?}");
        assert!(
            decision
                .reasons
                .iter()
                .any(|reason| reason.contains(&format!("{identifier}: "))),
            "{decision:?}"
        );
    }

    #[test]
    fn consume_admits_pinned_certifier() -> TestResult {
        let current = published_entry(artifact(TOOL_SERVER_ID, 0)?, CHECKED_AT + 60)?;
        let artifact_id = current.artifact_id.clone();
        let response = consume_under(current, &trusted())?;
        assert_eq!(response.admitted_count, 1, "{response:?}");
        assert_eq!(response.admitted_artifact_ids, vec![artifact_id]);
        assert!(response.decisions[0].accepted);
        assert!(response.decisions[0].reasons.is_empty());
        Ok(())
    }

    #[test]
    fn consume_does_not_admit_unpinned_certifier() -> TestResult {
        let current = published_entry(
            artifact_signed_by(TOOL_SERVER_ID, 0, &untrusted_signer())?,
            CHECKED_AT + 60,
        )?;
        let response = consume_under(current, &trusted())?;
        assert_not_admitted(&response, CERTIFICATION_SIGNER_UNTRUSTED);
        Ok(())
    }

    #[test]
    fn consume_does_not_admit_when_no_certifier_is_trusted() -> TestResult {
        let current = published_entry(artifact(TOOL_SERVER_ID, 0)?, CHECKED_AT + 60)?;
        let response = consume_under(current, &TrustedCertificationKeys::default())?;
        assert_not_admitted(&response, CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED);
        Ok(())
    }

    #[test]
    fn consume_does_not_admit_tampered_check_from_pinned_certifier() -> TestResult {
        let mut current = published_entry(artifact(TOOL_SERVER_ID, 0)?, CHECKED_AT + 60)?;
        current.artifact.body.checked_at += 1;
        let response = consume_under(current, &trusted())?;
        assert_eq!(response.admitted_count, 0);
        assert!(response.admitted_artifact_ids.is_empty());
        assert!(!response.decisions[0].accepted);
        let reasons = &response.decisions[0].reasons;
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("certification artifact signature is invalid")),
            "{reasons:?}"
        );
        assert!(
            !reasons.iter().any(|reason| {
                reason.contains(CERTIFICATION_SIGNER_UNTRUSTED)
                    || reason.contains(CERTIFICATION_TRUSTED_SIGNERS_UNCONFIGURED)
            }),
            "{reasons:?}"
        );
        Ok(())
    }

    #[test]
    fn consume_ignores_remote_signer_pinned() -> TestResult {
        let current = published_entry(
            artifact_signed_by(TOOL_SERVER_ID, 0, &untrusted_signer())?,
            CHECKED_AT + 60,
        )?;
        let mut resolution = serde_json::to_value(CertificationResolutionResponse {
            tool_server_id: current.tool_server_id.clone(),
            state: CertificationResolutionState::Active,
            total_entries: 1,
            current: Some(current),
        })?;
        let claimed = resolution
            .get_mut("current")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("the resolution carries a current entry")?;
        claimed.insert("signerPinned".to_string(), serde_json::Value::Bool(true));
        let response = consume_from(StubRegistry::serve_resolution(resolution)?, &trusted())?;
        assert_not_admitted(&response, CERTIFICATION_SIGNER_UNTRUSTED);
        Ok(())
    }
}
