//! HTTP handlers for the certification surface: the certification registry,
//! the public certification discovery/marketplace network, and the generic
//! trust-activation, governance, and open-market artifact endpoints.

use super::report_rendering::forward_post_to_leader;
use super::report_validation::{inspect_authority_state, run_authority_commit, validate_caller};
use super::*;

pub(crate) async fn handle_list_certifications(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsRead) {
        return response;
    }
    match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => Json(CertificationRegistryListResponse::from_registry(
            registry,
            &state.config.trusted_certification_keys,
        ))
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
    let registry = match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    match registry.get(&artifact_id) {
        Some(entry) => Json(CertificationEntryView::new(
            entry.clone(),
            &state.config.trusted_certification_keys,
        ))
        .into_response(),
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
    let path = match configured_registry_file(
        state.config.certification_registry_file.as_deref(),
        "--certification-registry-file",
        "certification registry",
    ) {
        Ok(path) => path,
        Err(response) => return response,
    };
    let trusted = state.config.trusted_certification_keys.clone();
    let lane = state.operator_registry_write_lane.clone();
    run_registry_update(&lane, move || {
        CertificationRegistry::update(&path, |registry| registry.publish(artifact, &trusted))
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
    let registry = match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    Json(CertificationResolutionView::new(
        registry.resolve(&tool_server_id),
        &state.config.trusted_certification_keys,
    ))
    .into_response()
}

pub(crate) async fn handle_public_resolve_certification(
    State(state): State<TrustServiceState>,
    AxumPath(tool_server_id): AxumPath<String>,
) -> Response {
    let registry = match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    Json(CertificationResolutionView::new(
        registry.resolve(&tool_server_id),
        &state.config.trusted_certification_keys,
    ))
    .into_response()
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
    let registry = match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let metadata = match configured_public_certification_metadata(&state.config) {
        Ok(metadata) => metadata,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(
        registry
            .search_public(&metadata.publisher, metadata.expires_at, &query)
            .map(|response| {
                CertificationPublicSearchView::new(
                    response,
                    &state.config.trusted_certification_keys,
                )
            }),
    )
    .into_response()
}

pub(crate) async fn handle_public_certification_transparency(
    State(state): State<TrustServiceState>,
    Query(query): Query<CertificationTransparencyQuery>,
) -> Response {
    let registry = match load_certification_registry_for_admin(&state.config) {
        Ok((_, registry)) => registry,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let metadata = match configured_public_certification_metadata(&state.config) {
        Ok(metadata) => metadata,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    certification_result(registry.transparency(
        &metadata.publisher,
        &query,
        &state.config.trusted_certification_keys,
    ))
    .into_response()
}

pub(crate) async fn handle_public_generic_namespace(
    State(state): State<TrustServiceState>,
) -> Response {
    match build_signed_generic_namespace(&state.config, &state.finding_challenge_clock) {
        Ok(namespace) => Json(namespace).into_response(),
        Err(error) => public_discovery_error_response(&error),
    }
}

pub(crate) async fn handle_public_generic_listings(
    State(state): State<TrustServiceState>,
    Query(query): Query<GenericListingQuery>,
) -> Response {
    match build_public_generic_listing_report(
        &state.config,
        state.receipt_store.as_deref(),
        &query,
        &state.finding_challenge_clock,
    ) {
        Ok(report) => Json(report).into_response(),
        Err(error) => public_discovery_error_response(&error),
    }
}

pub(crate) async fn handle_issue_generic_trust_activation(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<GenericTrustActivationIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::issue_signed_generic_trust_activation(state, &request)
    })
    .await
    {
        Ok(artifact) => Json(artifact).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_evaluate_generic_trust_activation(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<GenericTrustActivationEvaluationRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::evaluate_generic_trust_activation_request(state, &request)
    })
    .await
    {
        Ok(report) => Json(report).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_issue_generic_governance_charter(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<GenericGovernanceCharterIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::issue_signed_generic_governance_charter(state, &request)
    })
    .await
    {
        Ok(artifact) => Json(artifact).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_issue_generic_governance_case(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<GenericGovernanceCaseIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::issue_signed_generic_governance_case(state, &request)
    })
    .await
    {
        Ok(artifact) => Json(artifact).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_evaluate_generic_governance_case(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<GenericGovernanceCaseEvaluationRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match service_runtime::issuance::evaluate_generic_governance_case_request(&request) {
        Ok(report) => Json(report).into_response(),
        Err(error) => plain_http_error(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

pub(crate) async fn handle_issue_open_market_fee_schedule(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<OpenMarketFeeScheduleIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    // Governed issuance binds the signed schedule under the local fiscal fence, so
    // it has to run on the leader. Ungoverned issuance stays local and keeps signing
    // with this node's authority key.
    if state.fiscal_runtime.is_some() {
        match forward_post_to_leader(
            &state,
            &headers,
            OPEN_MARKET_FEE_SCHEDULE_ISSUE_PATH,
            &request,
        )
        .await
        {
            Ok(Some(response)) => return response,
            Ok(None) => {}
            Err(response) => return response,
        }
    }
    let prepared = match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::prepare_open_market_fee_schedule(state, &request)
    })
    .await
    {
        Ok(prepared) => prepared,
        Err(response) => return response,
    };
    let prepared = match prepared.into_unbound() {
        Ok(artifact) => return Json(artifact).into_response(),
        Err(prepared) => prepared,
    };
    // The binding observes the admitted authority inside its own commit
    // transaction, so nothing after that commit may refuse it.
    match run_authority_commit(&state, move |state| {
        service_runtime::issuance::bind_governed_fee_schedule(state, prepared)
    })
    .await
    {
        Ok(artifact) => Json(artifact).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_issue_open_market_penalty(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<OpenMarketPenaltyIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    // A fiscal penalty is authoritative against the active fee-schedule binding.
    // Followers can hold a stale resolver or still be in fallback, so governed
    // issuance must run on the leader before any validation or signing occurs.
    if state.fiscal_runtime.is_some() {
        match forward_post_to_leader(&state, &headers, OPEN_MARKET_PENALTY_ISSUE_PATH, &request)
            .await
        {
            Ok(Some(response)) => return response,
            Ok(None) => {}
            Err(response) => return response,
        }
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::issue_signed_open_market_penalty(state, &request)
    })
    .await
    {
        Ok(artifact) => Json(artifact).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_evaluate_open_market_penalty(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<OpenMarketPenaltyEvaluationRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::RegistryWrite) {
        return response;
    }
    match inspect_authority_state(&state, move |state| {
        service_runtime::issuance::evaluate_open_market_penalty_request(state, &request)
    })
    .await
    {
        Ok(report) => Json(report).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn handle_publish_certification_network(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CertificationNetworkPublishRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CertificationsWrite) {
        return response;
    }
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    match crate::certify::network::publish_certification_across_network(
        &network,
        &request.artifact,
        &request.operator_ids,
        &state.config.trusted_certification_keys,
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
    let (_, network) = match load_certification_discovery_network_for_admin(&state.config) {
        Ok(values) => values,
        Err(error) => return plain_http_error(StatusCode::CONFLICT, &error.to_string()),
    };
    let trusted = &state.config.trusted_certification_keys;
    certification_result(
        crate::certify::network::consume_public_certification_across_network(
            &network, &request, trusted,
        ),
    )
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
        CertificationRegistry::update(&path, |registry| {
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
        CertificationRegistry::update(&path, |registry| registry.dispute(&artifact_id, &request))
    })
    .await
}

fn certification_result<T: serde::Serialize>(result: Result<T, CliError>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(error) => plain_http_error(StatusCode::SERVICE_UNAVAILABLE, &error.to_string()),
    }
}
