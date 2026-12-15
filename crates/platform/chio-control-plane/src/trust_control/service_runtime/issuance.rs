use super::super::report_validation::load_authority_status_for_state;
use super::*;

pub(crate) const AUTHORITY_NOT_CONFIGURED: &str = "trust-control authority is not configured";
pub(crate) const AUTHORITY_KEY_MALFORMED: &str =
    "trust-control authority published a malformed signing key";
pub(crate) const NO_TRUSTED_SIGNING_KEYS: &str =
    "trust-control authority did not publish any trusted signing keys";
pub(crate) const NO_SIGNING_HEAD: &str = "trust-control authority did not publish a signing head";

/// Refuses unless the service's authority view is admitted and publishes a
/// usable issuer set. A stale, unconfirmed or expired view refuses with its
/// own admission response.
pub(crate) fn require_admitted_authority(state: &TrustServiceState) -> Result<(), Response> {
    let status = load_authority_status_for_state(state)?;
    admitted_authority_from_status(&status)
        .map_err(|reason| plain_http_error(StatusCode::SERVICE_UNAVAILABLE, reason))
}

pub(crate) fn admitted_authority_from_status(
    status: &TrustAuthorityStatus,
) -> Result<(), &'static str> {
    if !status.configured {
        return Err(AUTHORITY_NOT_CONFIGURED);
    }
    let parse = |value: &str| PublicKey::from_text(value).map_err(|_| AUTHORITY_KEY_MALFORMED);
    let trusted = status
        .trusted_public_keys
        .iter()
        .map(|value| parse(value))
        .collect::<Result<Vec<_>, _>>()?;
    let head = status.public_key.as_deref().map(parse).transpose()?;
    if trusted.is_empty() && (status.issuer_state.is_some() || head.is_none()) {
        return Err(NO_TRUSTED_SIGNING_KEYS);
    }
    head.ok_or(NO_SIGNING_HEAD)?;
    Ok(())
}

pub(crate) fn evaluate_federation_policy_request(
    state: &TrustServiceState,
    request: &FederationAdmissionEvaluationRequest,
    now: u64,
) -> Result<FederationAdmissionEvaluationResponse, CliError> {
    let (_, registry) = load_federation_policy_registry_for_admin(&state.config)?;
    let record = registry.get(&request.policy_id).cloned().ok_or_else(|| {
        CliError::cli_other_error(format!(
            "federation policy `{}` was not found",
            request.policy_id
        ))
    })?;
    verify_federation_admission_policy_record(&record, state.config.federation_identity_keys()?)?;

    let policy = &record.policy.body;
    let proof_of_work_required = record.anti_sybil.proof_of_work_bits.is_some();
    let proof_of_work_verified = record
        .anti_sybil
        .proof_of_work_bits
        .map(|difficulty_bits| {
            request.proof_of_work_nonce.as_deref().is_some_and(|nonce| {
                verify_admission_proof_of_work(
                    &request.policy_id,
                    &request.subject_key,
                    nonce,
                    difficulty_bits,
                )
            })
        })
        .unwrap_or(true);
    let bond_backed_required = record.anti_sybil.bond_backed_only;
    let bond_backed_satisfied = !bond_backed_required
        || request.requested_admission_class == GenericTrustAdmissionClass::BondBacked;

    let mut response = FederationAdmissionEvaluationResponse {
        policy_id: request.policy_id.clone(),
        subject_key: request.subject_key.clone(),
        requested_admission_class: request.requested_admission_class,
        accepted: false,
        decision_reason: String::new(),
        proof_of_work_required,
        proof_of_work_verified,
        bond_backed_required,
        bond_backed_satisfied,
        minimum_reputation_score: record.minimum_reputation_score,
        observed_reputation_score: None,
        rate_limit: None,
    };

    if !policy
        .allowed_admission_classes
        .contains(&request.requested_admission_class)
    {
        response.decision_reason =
            "requested admission class is not allowed by the signed federation policy".to_string();
        return Ok(response);
    }

    if proof_of_work_required && !proof_of_work_verified {
        response.decision_reason =
            "proof-of-work nonce did not satisfy the configured federation policy difficulty"
                .to_string();
        return Ok(response);
    }

    if !bond_backed_satisfied {
        response.decision_reason =
            "federation policy requires bond_backed admission for permissionless entry".to_string();
        return Ok(response);
    }

    if let Some(minimum_score) = record.minimum_reputation_score {
        let read_context = chio_kernel::ReceiptReadContext::admin_service();
        let selected = state
            .config
            .receipt_trust
            .snapshot()
            .map_err(TrustServiceConfig::receipt_trust_error)?;
        // Authority admission is a separate prerequisite for federation.
        require_admitted_authority(state).map_err(|response| {
            CliError::cli_other_error(format!(
                "federation reputation requires an admitted trust-control authority: {}",
                response_status_text(&response)
            ))
        })?;
        state.config.require_current_receipt_trust(&selected)?;
        let inspection = match state.receipt_store.as_deref() {
            Some(receipt_store) => crate::issuance::inspect_local_reputation_with_store(
                &request.subject_key,
                receipt_store,
                state.config.budget_db_path.as_deref(),
                None,
                None,
                state.config.issuance_policy.as_ref(),
                &state.config.receipt_trust,
                &read_context,
            ),
            None => crate::issuance::inspect_local_reputation_with_read_context(
                &request.subject_key,
                None,
                state.config.budget_db_path.as_deref(),
                None,
                None,
                state.config.issuance_policy.as_ref(),
                &state.config.receipt_trust,
                &read_context,
            ),
        }
        .map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to inspect local reputation for federation admission: {error}"
            ))
        })?;
        state.config.require_current_receipt_trust(&selected)?;
        response.observed_reputation_score = Some(inspection.effective_score);
        if inspection.effective_score < minimum_score {
            response.decision_reason = format!(
                "effective local reputation score {:.4} is below the federation threshold {:.4}",
                inspection.effective_score, minimum_score
            );
            return Ok(response);
        }
    }

    if let Some(limit) = record.anti_sybil.rate_limit.as_ref() {
        let mut limiter = state
            .federation_admission_rate_limiter
            .lock()
            .map_err(|_| {
                CliError::cli_other_error(
                    "federation admission rate limiter is poisoned".to_string(),
                )
            })?;
        let status = limiter.check_and_record(&request.policy_id, &request.subject_key, limit, now);
        let limited = status.retry_after_seconds.is_some();
        response.rate_limit = Some(status);
        if limited {
            response.decision_reason =
                "federation admission rate limit exceeded for the configured policy window"
                    .to_string();
            return Ok(response);
        }
    }

    response.accepted = true;
    response.decision_reason =
        "subject satisfied the configured federation reputation and anti-sybil controls"
            .to_string();
    Ok(response)
}
