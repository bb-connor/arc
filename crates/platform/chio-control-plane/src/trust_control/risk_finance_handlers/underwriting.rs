use super::*;
use crate::trust_control::report_rendering::forward_post_to_leader;

pub(crate) async fn handle_underwriting_policy_input(
    State(state): State<TrustServiceState>,
    Query(query): Query<UnderwritingPolicyInputQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReportsRead) {
        return response;
    }

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "trust service is missing receipt_db_path for underwriting input queries",
            );
        }
    };
    let enrollment = match ReportReceiptTrust::select(receipt_store, &state.config.receipt_trust) {
        Ok(enrollment) => enrollment,
        Err(error) => return error.into_response(),
    };
    let keypair = match load_report_signer::<UnderwritingPolicyInput>(
        state.config.authority_seed_path.as_deref(),
        state.config.authority_db_path.as_deref(),
    ) {
        Ok(keypair) => keypair,
        Err(error) => {
            return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    };

    let certification_registry = match state.certification_registry_source() {
        Ok(source) => source,
        Err(response) => return response,
    };
    match build_underwriting_policy_input(
        receipt_store,
        state.config.budget_db_path.as_deref(),
        certification_registry,
        &query,
        chio_kernel::ReceiptReadContext::admin_service(),
        &state.config.receipt_trust,
    ) {
        Ok(report) => match enrollment.checked(|| {
            SignedUnderwritingPolicyInput::sign(report, &keypair)
                .map_err(|error| TrustHttpError::internal(error.to_string()))
        }) {
            Ok(signed) => Json::<SignedUnderwritingPolicyInput>(signed).into_response(),
            Err(error) => error.into_response(),
        },
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_underwriting_decision_report(
    State(state): State<TrustServiceState>,
    Query(query): Query<UnderwritingPolicyInputQuery>,
    headers: HeaderMap,
) -> Response {
    let read_context = match resolve_admin_report_read_context(
        &headers,
        &state.config,
        "underwriting decision report",
    ) {
        Ok(context) => context,
        Err(response) => return response,
    };

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "trust service is missing receipt_db_path for underwriting decision queries",
            );
        }
    };

    let certification_registry = match state.certification_registry_source() {
        Ok(source) => source,
        Err(response) => return response,
    };
    match build_underwriting_decision_report_from_store(
        receipt_store,
        state.config.budget_db_path.as_deref(),
        certification_registry,
        &query,
        read_context,
        &state.config.receipt_trust,
    ) {
        Ok(report) => Json::<UnderwritingDecisionReport>(report).into_response(),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_underwriting_simulation_report(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<UnderwritingSimulationRequest>,
) -> Response {
    let read_context = match resolve_admin_report_read_context(
        &headers,
        &state.config,
        "underwriting simulation report",
    ) {
        Ok(context) => context,
        Err(response) => return response,
    };

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "trust service is missing receipt_db_path for underwriting simulation queries",
            );
        }
    };

    let certification_registry = match state.certification_registry_source() {
        Ok(source) => source,
        Err(response) => return response,
    };
    match build_underwriting_simulation_report_from_store(
        receipt_store,
        state.config.budget_db_path.as_deref(),
        certification_registry,
        &request,
        read_context,
        &state.config.receipt_trust,
    ) {
        Ok(report) => Json::<UnderwritingSimulationReport>(report).into_response(),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_query_underwriting_decisions(
    State(state): State<TrustServiceState>,
    Query(query): Query<UnderwritingDecisionQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReportsRead) {
        return response;
    }

    let receipt_store = match state.receipt_store() {
        Ok(store) => store,
        Err(response) => return response,
    };

    match receipt_store.query_underwriting_decisions(&query) {
        Ok(report) => Json::<UnderwritingDecisionListReport>(report).into_response(),
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) async fn handle_issue_underwriting_decision(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<UnderwritingDecisionIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CreditWrite) {
        return response;
    }

    // Fiscal underwriting resolves the premium against the active schedule. A
    // follower can be stale or in fallback, so governed issuance must run on the
    // elected leader before resolution, signing, or persistence.
    if state.fiscal_runtime.is_some() {
        match forward_post_to_leader(&state, &headers, UNDERWRITING_DECISION_ISSUE_PATH, &request)
            .await
        {
            Ok(Some(response)) => return response,
            Ok(None) => {}
            Err(response) => return response,
        }
    }

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "trust service is missing receipt_db_path for underwriting decision issuance",
            );
        }
    };

    let certification_registry = match state.certification_registry_source() {
        Ok(source) => source,
        Err(response) => return response,
    };
    match issue_signed_underwriting_decision_detailed(
        receipt_store,
        state.config.budget_db_path.as_deref(),
        state.config.authority_seed_path.as_deref(),
        state.config.authority_db_path.as_deref(),
        certification_registry,
        &request.query,
        request.supersedes_decision_id.as_deref(),
        chio_kernel::ReceiptReadContext::admin_service(),
        state.fiscal_runtime.as_deref(),
        &state.config.receipt_trust,
    ) {
        Ok(decision) => Json::<SignedUnderwritingDecision>(decision).into_response(),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_create_underwriting_appeal(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<UnderwritingAppealCreateRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CreditWrite) {
        return response;
    }

    let receipt_store = match state.receipt_store() {
        Ok(store) => store,
        Err(response) => return response,
    };
    match receipt_store.create_underwriting_appeal(&request) {
        Ok(record) => Json::<UnderwritingAppealRecord>(record).into_response(),
        Err(ReceiptStoreError::NotFound(message)) => {
            plain_http_error(StatusCode::NOT_FOUND, &message)
        }
        Err(ReceiptStoreError::Conflict(message)) => {
            plain_http_error(StatusCode::CONFLICT, &message)
        }
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) async fn handle_resolve_underwriting_appeal(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<UnderwritingAppealResolveRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CreditWrite) {
        return response;
    }

    let receipt_store = match state.receipt_store() {
        Ok(store) => store,
        Err(response) => return response,
    };
    match receipt_store.resolve_underwriting_appeal(&request) {
        Ok(record) => Json::<UnderwritingAppealRecord>(record).into_response(),
        Err(ReceiptStoreError::NotFound(message)) => {
            plain_http_error(StatusCode::NOT_FOUND, &message)
        }
        Err(ReceiptStoreError::Conflict(message)) => {
            plain_http_error(StatusCode::CONFLICT, &message)
        }
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}
