use super::*;

pub(crate) async fn handle_capital_book_report(
    State(state): State<TrustServiceState>,
    Query(query): Query<CapitalBookQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) =
        resolve_admin_report_read_context(&headers, &state.config, "capital book report")
    {
        return response;
    }

    let receipt_store = match state.receipt_store() {
        Ok(store) => store,
        Err(response) => return response,
    };
    let keypair = match load_behavioral_feed_signing_keypair(
        state.config.authority_seed_path.as_deref(),
        state.config.authority_db_path.as_deref(),
    ) {
        Ok(keypair) => keypair,
        Err(error) => {
            return plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    };

    let trusted = match state.enrolled_kernel_keys() {
        Ok(trusted) => trusted,
        Err(response) => return response,
    };
    match build_capital_book_report_from_store(&receipt_store, &query, &trusted) {
        Ok(report) => match SignedCapitalBookReport::sign(report, &keypair) {
            Ok(signed) => Json::<SignedCapitalBookReport>(signed).into_response(),
            Err(error) => plain_http_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
        },
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_issue_capital_execution_instruction(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CapitalExecutionInstructionRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CreditWrite) {
        return response;
    }

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::CONFLICT,
                "capital instruction issuance requires --receipt-db on the trust-control service",
            );
        }
    };

    let capital_authority = match require_capital_authority(state.config.capital_authority.as_ref())
    {
        Ok(trust) => trust,
        Err(error) => return error.into_response(),
    };

    let trusted = match state.enrolled_kernel_keys() {
        Ok(trusted) => trusted,
        Err(response) => return response,
    };
    match issue_signed_capital_execution_instruction_detailed(
        receipt_store,
        state.config.authority_seed_path.as_deref(),
        state.config.authority_db_path.as_deref(),
        &request,
        capital_authority,
        &trusted,
    ) {
        Ok(signed) => Json::<SignedCapitalExecutionInstruction>(signed).into_response(),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn handle_issue_capital_allocation_decision(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CapitalAllocationDecisionRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::CreditWrite) {
        return response;
    }

    let receipt_store = match state.receipt_store.as_deref() {
        Some(store) => store,
        None => {
            return plain_http_error(
                StatusCode::CONFLICT,
                "capital allocation issuance requires --receipt-db on the trust-control service",
            );
        }
    };

    let capital_authority = match require_capital_authority(state.config.capital_authority.as_ref())
    {
        Ok(trust) => trust,
        Err(error) => return error.into_response(),
    };

    let trusted = match state.enrolled_kernel_keys() {
        Ok(trusted) => trusted,
        Err(response) => return response,
    };
    match issue_signed_capital_allocation_decision_detailed(
        receipt_store,
        state.config.budget_db_path.as_deref(),
        state.config.authority_seed_path.as_deref(),
        state.config.authority_db_path.as_deref(),
        state.config.certification_registry_file.as_deref(),
        &request,
        capital_authority,
        &trusted,
    ) {
        Ok(signed) => Json::<SignedCapitalAllocationDecision>(signed).into_response(),
        Err(error) => error.into_response(),
    }
}
