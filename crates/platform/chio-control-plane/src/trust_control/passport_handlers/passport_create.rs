//! Trust-service passport creation. The service issues one reputation
//! credential for a subject under its enrolled Capability head, scored from
//! its own receipt store, and returns the passport that carries it. The
//! caller names the subject and window only; it never supplies a key, a
//! scorecard or evidence.

use super::*;
use crate::passport_attestation::{build_attestation_evidence, passport_scorecard};
use chio_security_types::clock::Clock;

/// The longest validity a caller may request. Issuance policy may lower it.
pub(crate) const MAX_PASSPORT_VALIDITY_DAYS: u32 = 365;

/// Named refusal when the service has no receipt store to score from.
pub(crate) const PASSPORT_RECEIPT_STORE_UNAVAILABLE: &str =
    "trust-control receipt store is unavailable for reputation credential issuance";

/// Bound on caller-supplied receipt log URLs carried in the evidence.
const MAX_RECEIPT_LOG_URLS: usize = 16;

enum Refusal {
    Request(String),
    Unavailable(&'static str),
    Denied(String),
    Failed(String),
}

impl Refusal {
    fn response(self) -> Response {
        match self {
            Self::Request(reason) => plain_http_error(StatusCode::BAD_REQUEST, &reason),
            Self::Unavailable(reason) => plain_http_error(StatusCode::SERVICE_UNAVAILABLE, reason),
            Self::Denied(reason) => plain_http_error(StatusCode::FORBIDDEN, &reason),
            Self::Failed(reason) => plain_http_error(StatusCode::SERVICE_UNAVAILABLE, &reason),
        }
    }
}

impl From<KernelError> for Refusal {
    fn from(error: KernelError) -> Self {
        match error {
            KernelError::CapabilityIssuanceDenied(reason) => Self::Denied(reason),
            other => Self::Failed(other.to_string()),
        }
    }
}

pub(crate) async fn handle_create_agent_passport(
    State(state): State<TrustServiceState>,
    headers: HeaderMap,
    Json(request): Json<CreateAgentPassportRequest>,
) -> Response {
    if let Err(response) = validate_caller(&headers, &state.config, Scope::PassportWrite) {
        return response;
    }
    match forward_post_to_leader(&state, &headers, PASSPORT_CREATE_PATH, &request).await {
        Ok(Some(response)) => return response,
        Ok(None) => {}
        Err(response) => return response,
    }
    match tokio::task::spawn_blocking(move || create_agent_passport(&state, request)).await {
        Ok(Ok(passport)) => Json(CreateAgentPassportResponse { passport }).into_response(),
        Ok(Err(refusal)) => refusal.response(),
        Err(_) => plain_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "passport creation task failed",
        ),
    }
}

fn create_agent_passport(
    state: &TrustServiceState,
    request: CreateAgentPassportRequest,
) -> Result<AgentPassport, Refusal> {
    let subject = PublicKey::from_text(&request.subject_public_key).map_err(|_| {
        Refusal::Request("subjectPublicKey must be canonical pk1 public key text".to_string())
    })?;
    if request.validity_days == 0 || request.validity_days > MAX_PASSPORT_VALIDITY_DAYS {
        return Err(Refusal::Request(format!(
            "validityDays must be between 1 and {MAX_PASSPORT_VALIDITY_DAYS}"
        )));
    }
    if request.receipt_log_urls.len() > MAX_RECEIPT_LOG_URLS {
        return Err(Refusal::Request(format!(
            "receiptLogUrls may name at most {MAX_RECEIPT_LOG_URLS} logs"
        )));
    }
    let source = state
        .config
        .capability_issuance
        .as_ref()
        .ok_or(Refusal::Unavailable(CAPABILITY_AUTHORITY_UNAVAILABLE))?;
    let store = state
        .receipt_store
        .as_deref()
        .ok_or(Refusal::Unavailable(PASSPORT_RECEIPT_STORE_UNAVAILABLE))?;

    let issued_at = source
        .clock()
        .unix_millis()
        .map_err(|error| Refusal::Failed(error.to_string()))?
        .as_secs();
    let until = request.until.unwrap_or(issued_at);
    if until > issued_at || request.since.is_some_and(|since| since > until) {
        return Err(Refusal::Request(
            "the attestation window must end no later than now and start before it ends"
                .to_string(),
        ));
    }
    let valid_until = u64::from(request.validity_days)
        .checked_mul(86_400)
        .and_then(|seconds| issued_at.checked_add(seconds))
        .ok_or_else(|| Refusal::Request("validityDays overflows the credential window".into()))?;

    let pins = state
        .config
        .receipt_trust
        .snapshot()
        .map_err(|error| Refusal::Failed(error.to_string()))?;
    let scoring = chio_reputation::ReputationConfig::default()
        .with_trusted_kernel_keys(pins.keys().cloned())
        .map_err(|error| Refusal::Failed(error.to_string()))?;
    let subject_id = subject.id();
    let subject_key = subject_id.to_string();
    let corpus = crate::issuance::build_local_reputation_corpus(
        &subject_key,
        store,
        state.config.budget_db_path.as_deref(),
        request.since,
        Some(until),
    )?;
    let scorecard =
        passport_scorecard(&subject_id, until, &corpus, &scoring).map_err(cli_refusal)?;
    let evidence = build_attestation_evidence(
        store,
        &subject_key,
        request.since,
        until,
        &request.receipt_log_urls,
        request.require_checkpoints,
    )
    .map_err(cli_refusal)?;

    let credential = source.issue_reputation_credential(
        &subject,
        scorecard,
        evidence,
        issued_at,
        valid_until,
    )?;
    let lease = source
        .verification_keys()
        .map_err(|error| Refusal::Failed(error.to_string()))?;
    chio_credentials::verify_reputation_credential(&credential, &lease, issued_at)
        .map_err(|error| Refusal::Failed(error.to_string()))?;
    let subject_did = chio_did::DidChio::for_public_key(&subject);
    chio_credentials::build_agent_passport(&subject_did.to_string(), vec![credential])
        .map_err(|error| Refusal::Failed(error.to_string()))
}

// Corpus and evidence refusals name the caller's window or subject.
fn cli_refusal(error: CliError) -> Refusal {
    Refusal::Request(error.to_string())
}

#[cfg(test)]
#[path = "passport_create_tests.rs"]
mod tests;
