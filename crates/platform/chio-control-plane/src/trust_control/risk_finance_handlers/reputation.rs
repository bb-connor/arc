use super::*;

pub(crate) async fn handle_local_reputation(
    State(state): State<TrustServiceState>,
    AxumPath(subject_key): AxumPath<String>,
    Query(query): Query<LocalReputationQuery>,
    headers: HeaderMap,
) -> Response {
    let clock_now = match unix_timestamp_now() {
        Ok(now) => now,
        Err(error) => return plain_http_error(StatusCode::SERVICE_UNAVAILABLE, error.code()),
    };
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReputationRead) {
        return response;
    }
    let Some(receipt_store) = state.receipt_store.as_deref() else {
        return plain_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust service is missing receipt_db_path for local reputation queries",
        );
    };

    let read_context = ReceiptReadContext::admin_service();
    let selection = match ReportReceiptTrust::select(receipt_store, &state.config.receipt_trust) {
        Ok(selection) => selection,
        Err(error) => return error.into_response(),
    };
    match issuance::inspect_local_reputation_with_store(
        &subject_key,
        receipt_store,
        state.config.budget_db_path.as_deref(),
        query.since,
        query.until,
        state.config.issuance_policy.as_ref(),
        &state.config.receipt_trust,
        &read_context,
    ) {
        Ok(mut inspection) => {
            match reputation::build_imported_trust_report(
                receipt_store,
                None,
                &inspection.subject_key,
                inspection.since,
                inspection.until,
                clock_now,
                &inspection.scoring,
            ) {
                Ok(report) => inspection.imported_trust = report,
                Err(error) => {
                    return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
                }
            }
            if let Err(error) = selection.current() {
                return error.into_response();
            }
            Json(inspection).into_response()
        }
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) async fn handle_reputation_compare(
    State(state): State<TrustServiceState>,
    AxumPath(subject_key): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<ReputationCompareRequest>,
) -> Response {
    let clock_now = match unix_timestamp_now() {
        Ok(now) => now,
        Err(error) => return plain_http_error(StatusCode::SERVICE_UNAVAILABLE, error.code()),
    };
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReputationWrite) {
        return response;
    }
    let issuer_keys = match passport_issuer_keys(&state, &request.passport) {
        Ok(keys) => keys,
        Err(response) => return response,
    };
    let Some(receipt_store) = state.receipt_store.as_deref() else {
        return plain_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust service is missing receipt_db_path for reputation compare queries",
        );
    };

    let read_context = ReceiptReadContext::admin_service();
    let selection = match ReportReceiptTrust::select(receipt_store, &state.config.receipt_trust) {
        Ok(selection) => selection,
        Err(error) => return error.into_response(),
    };
    let local = match issuance::inspect_local_reputation_with_store(
        &subject_key,
        receipt_store,
        state.config.budget_db_path.as_deref(),
        request.since,
        request.until,
        state.config.issuance_policy.as_ref(),
        &state.config.receipt_trust,
        &read_context,
    ) {
        Ok(local) => local,
        Err(error) => {
            return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    };
    let shared_evidence = match receipt_store.query_shared_evidence_report(&SharedEvidenceQuery {
        agent_subject: Some(local.subject_key.clone()),
        since: request.since,
        until: request.until,
        read_context: Some(chio_kernel::ReceiptReadContext::admin_service()),
        ..SharedEvidenceQuery::default()
    }) {
        Ok(report) => report,
        Err(error) => {
            return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    };
    let imported_trust = match reputation::build_imported_trust_report(
        receipt_store,
        None,
        &local.subject_key,
        local.since,
        local.until,
        clock_now,
        &local.scoring,
    ) {
        Ok(report) => report,
        Err(error) => {
            return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    };
    match reputation::build_reputation_comparison(
        local,
        &request.passport,
        &issuer_keys,
        request.verifier_policy.as_ref(),
        match unix_timestamp_now() {
            Ok(now) => now,
            Err(error) => return plain_http_error(StatusCode::SERVICE_UNAVAILABLE, error.code()),
        },
        shared_evidence,
        imported_trust,
    ) {
        Ok(comparison) => {
            if let Err(error) = selection.current() {
                return error.into_response();
            }
            Json::<reputation::PortableReputationComparison>(comparison).into_response()
        }
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) async fn handle_issue_portable_reputation_summary(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<PortableReputationSummaryIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReputationWrite) {
        return response;
    }
    match service_runtime::reputation::issue_signed_portable_reputation_summary(
        &state.config,
        &ExportSigners::from_state(&state),
        state.receipt_store.as_deref(),
        &request,
    ) {
        Ok(artifact) => Json(artifact).into_response(),
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

pub(crate) async fn handle_issue_portable_negative_event(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<PortableNegativeEventIssueRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReputationWrite) {
        return response;
    }
    match service_runtime::reputation::issue_signed_portable_negative_event(
        &state.config,
        &ExportSigners::from_state(&state),
        &request,
    ) {
        Ok(artifact) => Json(artifact).into_response(),
        Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

/// Refusal for portable reputation evaluation. Summaries and negative events
/// are signed by other operators, so they verify only under a pinned partner
/// issuer set, which the trust service does not hold. The service's own keys
/// never stand in for an outside party's.
pub(crate) const PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS: &str =
    "PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS: portable reputation from other operators verifies only under a pinned partner issuer set, and none is configured";

pub(crate) async fn handle_evaluate_portable_reputation(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(_request): Json<PortableReputationEvaluationRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::ReputationWrite) {
        return response;
    }
    portable_reputation_refusal()
}

fn portable_reputation_refusal() -> Response {
    plain_http_error(
        StatusCode::SERVICE_UNAVAILABLE,
        PORTABLE_REPUTATION_REQUIRES_PARTNER_ISSUERS,
    )
}

#[cfg(test)]
#[path = "reputation_tests.rs"]
mod tests;
