//! HTTP handlers for the certification surface: the certification registry
//! and the public certification discovery/marketplace network.

use super::report_validation::validate_caller;
use super::*;

/// The operator's pinned certifiers. A service with no certifier pin file
/// refuses every certification write and consume with a named 503.
fn certifier_pins(
    state: &TrustServiceState,
) -> Result<Arc<chio_core::crypto::DisjointRoleKeys>, Response> {
    state.trusted_certifier_keys.clone().ok_or_else(|| {
        plain_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!(
                "{}: no trusted certifier keys file is configured; every certification write is refused",
                crate::certify::CERTIFIER_PINS_UNCONFIGURED
            ),
        )
    })
}

pub(crate) async fn handle_list_certifications(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => Json(CertificationRegistryListResponse {
            configured: true,
            count: registry.artifacts.len(),
            artifacts: registry.artifacts.into_values().collect(),
        })
        .into_response(),
        Err(error) => plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    }
}

pub(crate) async fn handle_get_certification(
    State(state): State<TrustServiceState>,
    AxumPath(artifact_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    let registry = match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    match registry.get(&artifact_id) {
        Some(entry) => Json(entry.clone()).into_response(),
        None => plain_http_error(
            StatusCode::NOT_FOUND,
            &format!("certification artifact `{artifact_id}` was not found"),
        ),
    }
}

pub(crate) async fn handle_publish_certification(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(artifact): Json<SignedCertificationCheck>,
) -> Response {
    use super::registry_write_lane::{configured_registry_file, run_registry_update};
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let pins = match certifier_pins(&state) {
        Ok(pins) => pins,
        Err(response) => return response,
    };
    let path = match configured_registry_file(
        state.config.certification_registry_file.as_deref(),
        "--certification-registry-file",
        "certification registry",
    ) {
        Ok(path) => path,
        Err(response) => return response,
    };
    let lane = state.operator_registry_write_lane.clone();
    run_registry_update(&lane, move || {
        CertificationRegistry::update(&path, &pins, |registry| registry.publish(artifact, &pins))
    })
    .await
}

pub(crate) async fn handle_resolve_certification(
    State(state): State<TrustServiceState>,
    AxumPath(tool_server_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    let registry = match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    Json(registry.resolve(&tool_server_id)).into_response()
}

pub(crate) async fn handle_public_resolve_certification(
    State(state): State<TrustServiceState>,
    AxumPath(tool_server_id): AxumPath<String>,
) -> Response {
    let registry = match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    Json(registry.resolve(&tool_server_id)).into_response()
}

pub(crate) async fn handle_public_certification_metadata(
    State(state): State<TrustServiceState>,
) -> Response {
    match configured_public_certification_metadata(&state.config) {
        Ok(metadata) => Json(metadata).into_response(),
        Err(error) => plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    }
}

pub(crate) async fn handle_public_search_certifications(
    State(state): State<TrustServiceState>,
    Query(query): Query<CertificationPublicSearchQuery>,
) -> Response {
    let registry = match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let metadata = match configured_public_certification_metadata(&state.config) {
        Ok(metadata) => metadata,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(registry.search_public(&metadata.publisher, metadata.expires_at, &query))
        .into_response()
}

pub(crate) async fn handle_public_certification_transparency(
    State(state): State<TrustServiceState>,
    Query(query): Query<CertificationTransparencyQuery>,
) -> Response {
    let registry = match load_certification_registry_for_admin(&state) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let metadata = match configured_public_certification_metadata(&state.config) {
        Ok(metadata) => metadata,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(registry.transparency(&metadata.publisher, &query)).into_response()
}

pub(crate) async fn handle_publish_certification_network(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CertificationNetworkPublishRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let pins = match certifier_pins(&state) {
        Ok(pins) => pins,
        Err(response) => return response,
    };
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    match crate::certify::network::publish_certification_across_network(
        &network,
        &request.artifact,
        &request.operator_ids,
        &pins,
    ) {
        Ok(response) => Json(response).into_response(),
        Err(error) => plain_http_error(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

pub(crate) async fn handle_discover_certification(
    State(state): State<TrustServiceState>,
    AxumPath(tool_server_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let response =
        crate::certify::network::discover_certifications_across_network(&network, &tool_server_id);
    certification_result(response).into_response()
}

pub(crate) async fn handle_search_certification_marketplace(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Query(query): Query<CertificationMarketplaceSearchQuery>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(
        crate::certify::network::search_public_certifications_across_network(&network, &query),
    )
    .into_response()
}

pub(crate) async fn handle_transparency_certification_marketplace(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Query(query): Query<CertificationMarketplaceTransparencyQuery>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(
        crate::certify::network::transparency_public_certifications_across_network(
            &network, &query,
        ),
    )
    .into_response()
}

pub(crate) async fn handle_consume_certification_marketplace(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CertificationConsumptionRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let pins = match certifier_pins(&state) {
        Ok(pins) => pins,
        Err(response) => return response,
    };
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(crate::certify::network::consume_public_certification_across_network(
        &network, &request, &pins,
    ))
    .into_response()
}

pub(crate) async fn handle_revoke_certification(
    State(state): State<TrustServiceState>,
    AxumPath(artifact_id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<CertificationRevocationRequest>,
) -> Response {
    use super::registry_write_lane::{configured_registry_file, run_registry_update};
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let pins = match certifier_pins(&state) {
        Ok(pins) => pins,
        Err(response) => return response,
    };
    let path = match configured_registry_file(
        state.config.certification_registry_file.as_deref(),
        "--certification-registry-file",
        "certification registry",
    ) {
        Ok(path) => path,
        Err(response) => return response,
    };
    let lane = state.operator_registry_write_lane.clone();
    run_registry_update(&lane, move || {
        CertificationRegistry::update(&path, &pins, |registry| {
            registry.revoke(&artifact_id, request.reason.as_deref(), request.revoked_at)
        })
    })
    .await
}

pub(crate) async fn handle_dispute_certification(
    State(state): State<TrustServiceState>,
    AxumPath(artifact_id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<CertificationDisputeRequest>,
) -> Response {
    use super::registry_write_lane::{configured_registry_file, run_registry_update};
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let pins = match certifier_pins(&state) {
        Ok(pins) => pins,
        Err(response) => return response,
    };
    let path = match configured_registry_file(
        state.config.certification_registry_file.as_deref(),
        "--certification-registry-file",
        "certification registry",
    ) {
        Ok(path) => path,
        Err(response) => return response,
    };
    let lane = state.operator_registry_write_lane.clone();
    run_registry_update(&lane, move || {
        CertificationRegistry::update(&path, &pins, |registry| {
            registry.dispute(&artifact_id, &request)
        })
    })
    .await
}

fn certification_result<T: serde::Serialize>(result: Result<T, CliError>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => plain_http_error(StatusCode::SERVICE_UNAVAILABLE, &error.to_string()),
    }
}
