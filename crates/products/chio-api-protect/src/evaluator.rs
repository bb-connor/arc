//! Request evaluator: matches routes, checks capabilities, signs receipts.

use std::collections::HashMap;
use std::sync::Arc;

use chio_core_types::crypto::PublicKey;
use chio_core_types::receipt::metadata::GuardEvidence;
use chio_http_core::{
    AuthMethod, CallerIdentity, ChioHttpRequest, HttpAuthority, HttpAuthorityError,
    HttpAuthorityEvaluation, HttpAuthorityInput, HttpAuthorityPolicy, HttpAuthoritySigners,
    HttpMethod, HttpReceipt, Verdict,
};
use chio_kernel::stop::StopControl;
use chio_kernel::{ApprovalStore, ReceiptStore, RevocationStore, SignedExecutionNonce};
use chio_openapi::PolicyDecision;
use serde_json::Value;

#[path = "evaluator/route_matching.rs"]
mod route_matching;

#[path = "evaluator/diagnostics.rs"]
mod diagnostics;

#[cfg(test)]
#[path = "evaluator/capability_diagnostics_tests.rs"]
mod capability_diagnostics_tests;

/// Backend label reported through the sidecar health endpoint. A durable store
/// survives restart; an ephemeral one does not.
const BACKEND_DURABLE: &str = "durable";
const BACKEND_EPHEMERAL: &str = "ephemeral";

/// Evaluated result for a single HTTP request.
pub struct EvaluationResult {
    pub verdict: Verdict,
    pub receipt: HttpReceipt,
    pub evidence: Vec<GuardEvidence>,
    pub execution_nonce: Option<SignedExecutionNonce>,
}

/// Route information extracted from the OpenAPI spec.
#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub pattern: String,
    pub method: HttpMethod,
    pub operation_id: Option<String>,
    pub policy: PolicyDecision,
}

/// The request evaluator holds the loaded route table and shared HTTP authority.
pub struct RequestEvaluator {
    routes: Vec<RouteEntry>,
    allow_anonymous_reads: bool,
    authority: HttpAuthority,
    receipt_backend: &'static str,
    revocation_backend: &'static str,
}

#[derive(Clone)]
pub(crate) struct DurableAdmissionStores {
    pub(crate) store: Arc<dyn chio_kernel::QualifiedAdmissionProjectionStore>,
    pub(crate) outcome_store: Arc<dyn chio_kernel::tool_outcome::QualifiedToolOutcomeStore>,
    pub(crate) fence: chio_kernel::admission_operation::StoreMutationFence,
    /// The authority's own budget store. Durable operations, their preflight
    /// holds and their executable holds live in one authority.
    pub(crate) budget_store: Arc<dyn chio_kernel::budget_store::BudgetStore>,
    /// The stop control every kernel over this authority binds.
    pub(crate) stop: StopControl,
    /// The host's independent custody of original admission authorities and
    /// tool recoveries. No store read supplies it.
    pub(crate) origins: OriginalAdmissionCustody,
}

/// Host custody of original admission authorities and tool recoveries for
/// durable admission. The sidecar never defaults it.
#[derive(Clone)]
pub struct OriginalAdmissionCustody {
    pub authorities: Arc<dyn chio_kernel::admission_operation::OriginalAdmissionAuthorities>,
    pub tool_recoveries: Arc<dyn chio_kernel::OriginalToolRecoveries>,
}

impl DurableAdmissionStores {
    pub(crate) fn serving(
        authority: &chio_store_sqlite::SqliteAuthorityStore,
        origins: OriginalAdmissionCustody,
    ) -> Self {
        let store = Arc::new(authority.admission_operation_store());
        let fence = authority.mutation_fence();
        Self {
            stop: StopControl::durable(&store, fence.clone()),
            store,
            outcome_store: Arc::new(authority.tool_outcome_store()),
            fence,
            budget_store: Arc::new(authority.budget_store()),
            origins,
        }
    }
}

impl RequestEvaluator {
    /// Build an evaluator whose embedded kernel keeps its receipt log and
    /// revocation state in memory; both are lost on restart. Ephemerality is
    /// opted into through the constructor name so an embedder never gets
    /// in-memory audit state by mistake. Durable-by-default construction goes
    /// through [`RequestEvaluator::new_with_durable_stores`].
    pub fn new_ephemeral(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
    ) -> Result<Self, HttpAuthorityError> {
        Self::new_ephemeral_with_approval_store_and_trusted_capability_issuers(
            routes,
            signers,
            policy_hash,
            Arc::new(chio_kernel::InMemoryApprovalStore::new()),
            Vec::new(),
        )
    }

    /// Ephemeral evaluator with explicitly trusted capability issuers; see
    /// [`RequestEvaluator::new_ephemeral`].
    pub fn new_ephemeral_with_trusted_capability_issuers(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
        trusted_capability_issuers: Vec<PublicKey>,
    ) -> Result<Self, HttpAuthorityError> {
        Self::new_ephemeral_with_approval_store_and_trusted_capability_issuers(
            routes,
            signers,
            policy_hash,
            Arc::new(chio_kernel::InMemoryApprovalStore::new()),
            trusted_capability_issuers,
        )
    }

    /// Ephemeral evaluator with a caller-provided approval store; see
    /// [`RequestEvaluator::new_ephemeral`].
    pub fn new_ephemeral_with_approval_store(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
        approval_store: Arc<dyn ApprovalStore>,
    ) -> Result<Self, HttpAuthorityError> {
        Self::new_ephemeral_with_approval_store_and_trusted_capability_issuers(
            routes,
            signers,
            policy_hash,
            approval_store,
            Vec::new(),
        )
    }

    /// Ephemeral evaluator with a caller-provided approval store and explicitly
    /// trusted capability issuers; see [`RequestEvaluator::new_ephemeral`].
    pub fn new_ephemeral_with_approval_store_and_trusted_capability_issuers(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
        approval_store: Arc<dyn ApprovalStore>,
        trusted_capability_issuers: Vec<PublicKey>,
    ) -> Result<Self, HttpAuthorityError> {
        let authority = HttpAuthority::builder()
            .approval_store(approval_store)
            .trusted_capability_issuers(trusted_capability_issuers)
            .allow_ephemeral_receipt_log(true)
            .allow_ephemeral_revocation_store(true)
            .build(signers, policy_hash)?;
        Ok(Self {
            routes,
            allow_anonymous_reads: false,
            authority,
            receipt_backend: BACKEND_EPHEMERAL,
            revocation_backend: BACKEND_EPHEMERAL,
        })
    }

    /// Build an evaluator whose embedded kernel is backed by durable stores when
    /// provided. A `Some` store is attached and the kernel runs fail-closed
    /// against it. When a store is absent (or an attached one reports ephemeral),
    /// the kernel runs in-memory for that backend only when `allow_ephemeral` is
    /// set: durable-by-default, an operator must explicitly opt into losing
    /// receipts or revocation state on restart rather than getting it silently.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_durable_stores(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
        approval_store: Arc<dyn ApprovalStore>,
        trusted_capability_issuers: Vec<PublicKey>,
        receipt_store: Option<Arc<dyn ReceiptStore>>,
        revocation_store: Option<Arc<dyn RevocationStore>>,
        allow_ephemeral: bool,
    ) -> Result<Self, HttpAuthorityError> {
        Self::new_with_durable_stores_and_admission(
            routes,
            signers,
            policy_hash,
            approval_store,
            trusted_capability_issuers,
            receipt_store,
            revocation_store,
            None,
            None,
            allow_ephemeral,
            Arc::new(chio_security_types::clock::SystemClock),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_durable_stores_and_admission(
        routes: Vec<RouteEntry>,
        signers: HttpAuthoritySigners,
        policy_hash: String,
        approval_store: Arc<dyn ApprovalStore>,
        trusted_capability_issuers: Vec<PublicKey>,
        receipt_store: Option<Arc<dyn ReceiptStore>>,
        revocation_store: Option<Arc<dyn RevocationStore>>,
        durable_admission: Option<DurableAdmissionStores>,
        dpop_replay_authority: Option<chio_kernel::dpop::authority::DpopReplayAuthority>,
        allow_ephemeral: bool,
        clock: Arc<dyn chio_security_types::clock::Clock>,
    ) -> Result<Self, HttpAuthorityError> {
        let receipt_backend = if receipt_store.is_some() {
            BACKEND_DURABLE
        } else {
            BACKEND_EPHEMERAL
        };
        // A revocation store counts as durable only if it survives a restart. An
        // in-memory store may be attached to share its handle with the sidecar's
        // release path in ephemeral mode; it must still report ephemeral so it
        // neither advertises a durable backend nor falsely satisfies the kernel's
        // revocation-durability gate.
        let revocation_is_ephemeral = revocation_store
            .as_ref()
            .is_none_or(|store| store.is_ephemeral());
        let revocation_backend = if revocation_is_ephemeral {
            BACKEND_EPHEMERAL
        } else {
            BACKEND_DURABLE
        };

        // The ephemeral allowances gate on the explicit opt-in, not on whether a
        // durable store happens to be absent. A durable revocation store keeps
        // the gate satisfied regardless (the kernel checks the store's own
        // durability); an absent or in-memory one requires `allow_ephemeral`, so
        // an embedder with durable receipts can never silently re-accept a
        // capability revoked before a restart from in-memory revocation state.
        let mut builder = HttpAuthority::builder()
            .clock(clock)
            .approval_store(approval_store)
            .trusted_capability_issuers(trusted_capability_issuers)
            .allow_ephemeral_receipt_log(allow_ephemeral)
            .allow_ephemeral_revocation_store(allow_ephemeral);
        if let Some(store) = receipt_store {
            builder = builder.receipt_store(store);
        }
        if let Some(store) = revocation_store {
            builder = builder.revocation_store(store);
        }
        if let Some(durable) = durable_admission {
            builder = builder
                .durable_admission_stores(
                    durable.store,
                    durable.outcome_store,
                    durable.fence,
                    durable.origins.authorities,
                    durable.origins.tool_recoveries,
                )
                .stop_control(durable.stop);
        }
        if let Some(authority) = dpop_replay_authority {
            builder = builder.dpop_replay_authority(authority);
        }
        let authority = builder.build(signers, policy_hash)?;

        Ok(Self {
            routes,
            allow_anonymous_reads: false,
            authority,
            receipt_backend,
            revocation_backend,
        })
    }

    /// Permit anonymous calls only on known routes classified as reads by local policy.
    /// This opt-in never authorizes an unmatched route.
    #[must_use]
    pub fn with_anonymous_reads(mut self, allow: bool) -> Self {
        self.allow_anonymous_reads = allow;
        self
    }

    fn authority_policy(&self, policy: PolicyDecision, matched: bool) -> HttpAuthorityPolicy {
        if !matched {
            HttpAuthorityPolicy::DenyAll
        } else if self.allow_anonymous_reads && policy == PolicyDecision::SessionAllow {
            HttpAuthorityPolicy::SessionAllow
        } else {
            HttpAuthorityPolicy::DenyByDefault
        }
    }

    /// Health label for the embedded kernel's receipt backend.
    pub fn receipt_backend(&self) -> &'static str {
        self.receipt_backend
    }

    /// Health label for the embedded kernel's revocation backend.
    pub fn revocation_backend(&self) -> &'static str {
        self.revocation_backend
    }

    /// The stop control the embedded kernel enforces.
    #[must_use]
    pub fn stop_control(&self) -> &StopControl {
        self.authority.stop_control()
    }

    #[cfg(test)]
    #[must_use]
    pub fn approval_store(&self) -> Arc<dyn ApprovalStore> {
        self.authority.approval_store()
    }

    #[cfg(test)]
    pub fn enable_strict_execution_nonce_for_tests(&mut self) {
        let cfg = chio_kernel::ExecutionNonceConfig {
            nonce_ttl_secs: 30,
            nonce_store_capacity: 1024,
            require_nonce: true,
        };
        let store = Box::new(chio_kernel::InMemoryExecutionNonceStore::from_config(&cfg));
        if let Err(error) = self.authority.set_execution_nonce_store(cfg, store) {
            panic!("strict execution nonce test setup failed: {error}");
        }
    }

    /// Evaluate an incoming HTTP request against the route table.
    pub fn evaluate(
        &self,
        method: HttpMethod,
        path: &str,
        query: &HashMap<String, String>,
        headers: &HashMap<String, String>,
        body_hash: Option<String>,
        body_length: u64,
    ) -> Result<EvaluationResult, crate::error::ProtectError> {
        self.evaluate_with_execution_nonce(
            method,
            path,
            query,
            headers,
            body_hash,
            body_length,
            None,
        )
    }

    /// Evaluate an incoming HTTP request with an optional direct-proxy nonce.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_execution_nonce(
        &self,
        method: HttpMethod,
        path: &str,
        query: &HashMap<String, String>,
        headers: &HashMap<String, String>,
        body_hash: Option<String>,
        body_length: u64,
        execution_nonce: Option<&SignedExecutionNonce>,
    ) -> Result<EvaluationResult, crate::error::ProtectError> {
        // A nonce retry is the same request; retain its signed idempotency identity.
        let request_id = execution_nonce.map_or_else(
            || uuid::Uuid::now_v7().to_string(),
            |nonce| nonce.nonce.bound_to.request_id.clone(),
        );
        let caller = caller_identity_from_headers(headers);
        let (route_pattern, matched_policy, matched) = self.match_route_with_status(method, path);
        let result = self.authority.evaluate(HttpAuthorityInput {
            request_id,
            method,
            route_pattern,
            path,
            query,
            caller,
            body_hash,
            body_length,
            session_id: None,
            capability_id_hint: None,
            presented_capability: extract_presented_capability(headers, query),
            requested_tool_server: None,
            requested_tool_name: None,
            requested_arguments: None,
            execution_nonce,
            model_metadata: None,
            unsupported_authorization_extension: None,
            policy: self.authority_policy(matched_policy, matched),
        })?;
        Ok(result.into())
    }

    /// Evaluate a fully normalized sidecar request.
    pub fn evaluate_chio_request(
        &self,
        request: ChioHttpRequest,
        presented_capability: Option<&str>,
    ) -> Result<EvaluationResult, crate::error::ProtectError> {
        let unsupported_authorization_extension = request.unsupported_authorization_extension();
        let ChioHttpRequest {
            request_id,
            method,
            route_pattern: _client_route_pattern,
            path,
            query,
            headers,
            caller,
            body_hash,
            body_length,
            session_id,
            capability_id,
            tool_server,
            tool_name,
            arguments,
            model_metadata,
            execution_nonce,
            ..
        } = request;
        let (route_pattern, matched_policy, matched) = self.match_route_with_status(method, &path);
        let raw_capability =
            presented_capability.or_else(|| extract_presented_capability(&headers, &query));
        let arguments = arguments.unwrap_or(Value::Null);
        let result = self.authority.evaluate(HttpAuthorityInput {
            request_id,
            method,
            route_pattern,
            path: &path,
            query: &query,
            caller,
            body_hash,
            body_length,
            session_id,
            capability_id_hint: capability_id.as_deref(),
            presented_capability: raw_capability,
            requested_tool_server: tool_server.as_deref(),
            requested_tool_name: tool_name.as_deref(),
            requested_arguments: Some(&arguments),
            execution_nonce: execution_nonce.as_ref(),
            model_metadata: model_metadata.as_ref(),
            unsupported_authorization_extension,
            policy: self.authority_policy(matched_policy, matched),
        })?;
        Ok(result.into())
    }
}

fn extract_presented_capability<'a>(
    headers: &'a HashMap<String, String>,
    query: &'a HashMap<String, String>,
) -> Option<&'a str> {
    header_value(headers, "x-chio-capability")
        .or_else(|| query.get("chio_capability").map(String::as_str))
}

impl RequestEvaluator {
    pub fn finalize_receipt(
        &self,
        decision_receipt: &HttpReceipt,
        response_status: u16,
    ) -> Result<HttpReceipt, crate::error::ProtectError> {
        self.authority
            .finalize_decision_receipt(decision_receipt, response_status)
            .map_err(Into::into)
    }
}

impl From<HttpAuthorityEvaluation> for EvaluationResult {
    fn from(value: HttpAuthorityEvaluation) -> Self {
        if let Some(source) = &value.capability_input_error {
            diagnostics::record_capability_input_error(source);
        }
        Self {
            verdict: value.verdict,
            receipt: value.receipt,
            evidence: value.evidence,
            execution_nonce: value.execution_nonce,
        }
    }
}

impl From<HttpAuthorityError> for crate::error::ProtectError {
    fn from(value: HttpAuthorityError) -> Self {
        match value {
            HttpAuthorityError::Clock(source) => Self::Clock(source),
            HttpAuthorityError::CallerIdentity(message)
            | HttpAuthorityError::ContentHash(message)
            | HttpAuthorityError::Kernel(message) => Self::Evaluation(message),
            HttpAuthorityError::PendingApproval {
                approval_id,
                kernel_receipt_id,
            } => Self::PendingApproval {
                approval_id,
                kernel_receipt_id,
            },
            HttpAuthorityError::ReceiptSign(message) => Self::ReceiptSign(message),
        }
    }
}

/// Match OpenAPI-style path templates such as `/pets/{petId}`.
fn path_matches_pattern(path: &str, pattern: &str) -> bool {
    let mut path_segments = path.split('/');
    let mut pattern_segments = pattern.split('/');

    loop {
        match (path_segments.next(), pattern_segments.next()) {
            (Some(path_segment), Some(pattern_segment))
                if path_segment_matches_pattern(path_segment, pattern_segment) => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn path_segment_matches_pattern(path_segment: &str, pattern_segment: &str) -> bool {
    !path_segment.is_empty() && pattern_segment.starts_with('{') && pattern_segment.ends_with('}')
        || path_segment == pattern_segment
}

/// Extract caller identity from HTTP headers.
pub(crate) fn caller_identity_from_headers(headers: &HashMap<String, String>) -> CallerIdentity {
    // Authorization headers become stable hashed caller identities.
    if let Some(auth) = header_value(headers, "authorization") {
        if let Some(token) = auth.strip_prefix("Bearer ") {
            if credential_value_is_well_formed(token) {
                let token_hash = chio_core_types::sha256_hex(token.as_bytes());
                return CallerIdentity {
                    subject: format!("bearer:{}", &token_hash[..16]),
                    auth_method: AuthMethod::Bearer { token_hash },
                    verified: false,
                    tenant: None,
                    agent_id: None,
                };
            }
        }
    }

    // API keys follow the same non-secret identity derivation.
    if let Some(key_value) = header_value(headers, "x-api-key") {
        if credential_value_is_well_formed(key_value) {
            let key_hash = chio_core_types::sha256_hex(key_value.as_bytes());
            return CallerIdentity {
                subject: format!("apikey:{}", &key_hash[..16]),
                auth_method: AuthMethod::ApiKey {
                    key_name: "x-api-key".to_string(),
                    key_hash,
                },
                verified: false,
                tenant: None,
                agent_id: None,
            };
        }
    }

    CallerIdentity::anonymous()
}

pub(crate) fn header_value<'a>(
    headers: &'a HashMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn credential_value_is_well_formed(value: &str) -> bool {
    !value.trim().is_empty()
        && value.trim() == value
        && !value.chars().any(|character| character.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::capability::{
        governance::ProvenanceEvidenceClass,
        scope::{ChioScope, Constraint, ModelMetadata, ModelSafetyTier, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    };
    use chio_http_core::{
        http_status_scope, CHIO_DECISION_RECEIPT_ID_KEY, CHIO_HTTP_STATUS_SCOPE_DECISION,
        CHIO_HTTP_STATUS_SCOPE_FINAL,
    };

    use crate::proxy::test_custody;
    use crate::proxy::test_custody::VerifiesUnderCustody as _;
    use chio_core_types::crypto::{AuthorityRole, RoleSigner, Signer};
    use chio_test_support::prelude::*;

    /// The sidecar's own Capability signer: the HTTP authority trusts its own
    /// Capability slot.
    fn own_capability_signer() -> RoleSigner {
        test_custody::role_signer(AuthorityRole::Capability, test_custody::CAPABILITY)
    }

    /// An external issuer the operator trusts explicitly.
    fn external_issuer() -> RoleSigner {
        test_custody::issuer()
    }

    fn registered_test_routes() -> Vec<RouteEntry> {
        [
            ("/pets", HttpMethod::Get),
            ("/pets", HttpMethod::Post),
            ("/chio/tools/{server}/{tool}", HttpMethod::Get),
            ("/chio/tools/{server}/{tool}", HttpMethod::Post),
        ]
        .into_iter()
        .map(|(path, method)| RouteEntry {
            pattern: path.into(),
            method,
            operation_id: None,
            policy: if method.is_safe() {
                PolicyDecision::SessionAllow
            } else {
                PolicyDecision::DenyByDefault
            },
        })
        .collect()
    }

    #[test]
    fn durable_evaluator_reports_durable_backends() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let receipt_store: Arc<dyn chio_kernel::ReceiptStore> =
            Arc::new(chio_store_sqlite::SqliteReceiptStore::open(
                dir.path().join("receipts.db"),
                test_custody::signers().receipt_trust()?,
            )?);
        let revocation_store: Arc<dyn chio_kernel::RevocationStore> = Arc::new(
            chio_store_sqlite::SqliteRevocationStore::open(dir.path().join("revocations.db"))?,
        );
        let authority_database = dir.path().join("authority.db");
        let authority_locks = dir.path().join("authority-locks");
        let mut lock_root_builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            lock_root_builder.mode(0o700);
        }
        lock_root_builder.create(&authority_locks)?;
        chio_store_sqlite::SqliteAuthorityStore::provision(&authority_database, &authority_locks)?;
        let authority = chio_store_sqlite::SqliteAuthorityStore::open_serving(
            &authority_database,
            &authority_locks,
        )?;
        let evaluator = RequestEvaluator::new_with_durable_stores_and_admission(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            chio_core_types::sha256_hex(b"test-policy"),
            Arc::new(chio_kernel::InMemoryApprovalStore::new()),
            Vec::new(),
            Some(receipt_store),
            Some(revocation_store),
            Some(DurableAdmissionStores::serving(
                &authority,
                test_custody::original_admission_custody(),
            )),
            None,
            false,
            Arc::new(chio_security_types::clock::SystemClock),
        )?
        .with_anonymous_reads(true);
        assert_eq!(evaluator.receipt_backend(), "durable");
        assert_eq!(evaluator.revocation_backend(), "durable");
        let evaluated = evaluator.evaluate(
            HttpMethod::Get,
            "/pets",
            &HashMap::new(),
            &HashMap::new(),
            None,
            0,
        )?;
        assert!(evaluated.verdict.is_allowed());
        Ok(())
    }

    #[test]
    fn a_durable_stop_survives_reopening_the_authority_and_denies_evaluation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use chio_kernel::stop::{
            ResumeCommand, StopAuthorizer, StopCommand, StopEpochId, StopRequestPath,
        };
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let authority_database = dir.path().join("authority.db");
        let authority_locks = dir.path().join("authority-locks");
        let mut lock_root_builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            lock_root_builder.mode(0o700);
        }
        lock_root_builder.create(&authority_locks)?;
        chio_store_sqlite::SqliteAuthorityStore::provision(&authority_database, &authority_locks)?;
        let clock = chio_security_types::clock::FixedClock::new(1_800_000_000);
        let open = || -> Result<DurableAdmissionStores, Box<dyn std::error::Error>> {
            let authority = chio_store_sqlite::SqliteAuthorityStore::open_serving_with_clock(
                &authority_database,
                &authority_locks,
                Arc::new(clock),
            )?;
            Ok(DurableAdmissionStores::serving(
                &authority,
                test_custody::original_admission_custody(),
            ))
        };
        let authorizer = || StopAuthorizer::shared_credential("api-protect-test");
        {
            let durable = open()?;
            let stopped = durable.stop.stop(StopCommand {
                reason: "incident".into(),
                authorizer: authorizer(),
                requested_via: StopRequestPath::OfflineCli,
                allow_containment: false,
            })?;
            assert_eq!(stopped.durability, "durable");
        }

        let durable = open()?;
        assert!(durable.stop.status().stopped);
        let receipt_store: Arc<dyn chio_kernel::ReceiptStore> =
            Arc::new(chio_store_sqlite::SqliteReceiptStore::open(
                dir.path().join("receipts.db"),
                test_custody::signers().receipt_trust()?,
            )?);
        let revocation_store: Arc<dyn chio_kernel::RevocationStore> = Arc::new(
            chio_store_sqlite::SqliteRevocationStore::open(dir.path().join("revocations.db"))?,
        );
        let evaluator = RequestEvaluator::new_with_durable_stores_and_admission(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            chio_core_types::sha256_hex(b"test-policy"),
            Arc::new(chio_kernel::InMemoryApprovalStore::new()),
            Vec::new(),
            Some(receipt_store),
            Some(revocation_store),
            Some(durable),
            None,
            false,
            Arc::new(clock),
        )?
        .with_anonymous_reads(true);
        let evaluate = || {
            evaluator.evaluate(
                HttpMethod::Get,
                "/pets",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
        };
        assert!(matches!(
            evaluate(),
            Err(crate::error::ProtectError::Evaluation(reason))
                if reason == chio_kernel::EMERGENCY_STOP_DENY_REASON
        ));

        let head = evaluator
            .stop_control()
            .status()
            .head
            .ok_or("stopped head")?;
        evaluator.stop_control().resume(ResumeCommand {
            expected_epoch: Some(StopEpochId {
                chain_generation: head.chain_generation,
                epoch: head.epoch,
            }),
            authorizer: authorizer(),
            requested_via: StopRequestPath::OfflineCli,
        })?;
        assert!(evaluate()?.verdict.is_allowed());
        Ok(())
    }

    /// Durable-by-default for revocation: an evaluator with durable receipts but
    /// no durable revocation store must fail closed on a mediated request unless
    /// the operator explicitly opts into ephemeral operation. Without the opt-in
    /// the kernel refuses pre-dispatch rather than serving a capability whose
    /// revocation state is lost on restart; with it, the same request serves,
    /// matching the explicit-ephemeral path.
    #[test]
    fn durable_evaluator_requires_explicit_opt_in_for_ephemeral_revocation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let keypair = own_capability_signer();
        let mut headers = HashMap::new();
        headers.insert(
            "X-Chio-Capability".to_string(),
            signed_capability_token_json(&keypair, "cap-revocation-gate"),
        );

        let build = |file: &str,
                     allow_ephemeral: bool|
         -> Result<RequestEvaluator, Box<dyn std::error::Error>> {
            let receipt_store: Arc<dyn chio_kernel::ReceiptStore> =
                Arc::new(chio_store_sqlite::SqliteReceiptStore::open(
                    dir.path().join(file),
                    test_custody::signers().receipt_trust()?,
                )?);
            Ok(RequestEvaluator::new_with_durable_stores(
                registered_test_routes(),
                test_custody::signers().http_authority_signers(),
                "test-policy".to_string(),
                Arc::new(chio_kernel::InMemoryApprovalStore::new()),
                Vec::new(),
                Some(receipt_store),
                None,
                allow_ephemeral,
            )?)
        };

        // No opt-in: durable receipts plus in-memory revocation fails closed.
        // The kernel refuses pre-dispatch, surfaced as an evaluation error.
        let denied = build("gated.db", false)?.evaluate(
            HttpMethod::Post,
            "/pets",
            &HashMap::new(),
            &headers,
            None,
            0,
        );
        let error = match denied {
            Ok(_) => panic!("in-memory revocation without an opt-in must fail closed"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("revocation"),
            "the failure must name the missing revocation durability, got: {error}"
        );

        // Explicit opt-in: the same configuration serves the request.
        let allowed = build("opted.db", true)?.evaluate(
            HttpMethod::Post,
            "/pets",
            &HashMap::new(),
            &headers,
            None,
            0,
        )?;
        assert!(
            allowed.verdict.is_allowed(),
            "an explicit ephemeral opt-in restores in-memory revocation serving"
        );
        Ok(())
    }

    #[test]
    fn evaluator_without_durable_stores_reports_ephemeral_backends(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let evaluator = RequestEvaluator::new_with_durable_stores(
            Vec::new(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
            Arc::new(chio_kernel::InMemoryApprovalStore::new()),
            Vec::new(),
            None,
            None,
            true,
        )?;
        assert_eq!(evaluator.receipt_backend(), "ephemeral");
        assert_eq!(evaluator.revocation_backend(), "ephemeral");
        Ok(())
    }

    fn signed_capability_token_json(issuer: &RoleSigner, id: &str) -> String {
        signed_capability_token_json_with_scope(
            issuer,
            id,
            ChioScope {
                grants: vec![chio_http_core::http_authority_tool_grant()],
                ..ChioScope::default()
            },
        )
    }

    fn signed_capability_token_json_with_scope(
        issuer: &RoleSigner,
        id: &str,
        scope: ChioScope,
    ) -> String {
        let now = chrono::Utc::now().timestamp() as u64;
        let issuer_id = issuer.public_key().test_unwrap().id();
        let token = CapabilityToken::sign(
            CapabilityTokenBody {
                id: id.to_string(),
                issuer: issuer_id,
                subject: issuer_id,
                scope,
                issued_at: now.saturating_sub(60),
                expires_at: now + 3600,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            issuer,
        )
        .test_unwrap();
        serde_json::to_string(&token).test_unwrap()
    }

    #[test]
    fn path_matching() {
        assert!(path_matches_pattern("/pets/42", "/pets/{petId}"));
        assert!(path_matches_pattern("/pets", "/pets"));
        assert!(!path_matches_pattern("/pets/42/toys", "/pets/{petId}"));
        assert!(!path_matches_pattern("/dogs/42", "/pets/{petId}"));
    }

    #[test]
    fn extract_bearer_caller() {
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer mytoken123".to_string());
        let caller = caller_identity_from_headers(&headers);
        assert!(caller.subject.starts_with("bearer:"));
        assert!(matches!(caller.auth_method, AuthMethod::Bearer { .. }));
    }

    #[test]
    fn extract_bearer_caller_accepts_case_insensitive_authorization_header() {
        let mut headers = HashMap::new();
        headers.insert("AUTHORIZATION".to_string(), "Bearer mytoken123".to_string());
        let caller = caller_identity_from_headers(&headers);
        assert!(caller.subject.starts_with("bearer:"));
        assert!(matches!(caller.auth_method, AuthMethod::Bearer { .. }));
    }

    #[test]
    fn extract_caller_ignores_blank_bearer_token() {
        let mut headers = HashMap::new();
        headers.insert("authorization".to_string(), "Bearer ".to_string());

        let caller = caller_identity_from_headers(&headers);

        assert!(matches!(caller.auth_method, AuthMethod::Anonymous));
        assert_eq!(caller.subject, "anonymous");
    }

    #[test]
    fn extract_anonymous_caller() {
        let headers = HashMap::new();
        let caller = caller_identity_from_headers(&headers);
        assert_eq!(caller.subject, "anonymous");
    }

    #[test]
    fn evaluate_get_allowed_with_explicit_anonymous_policy() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Get,
            operation_id: Some("listPets".to_string()),
            policy: PolicyDecision::SessionAllow,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let result = evaluator
            .evaluate(
                HttpMethod::Get,
                "/pets",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_allowed());
        assert!(result.receipt.verifies_under_custody());
        assert_eq!(
            http_status_scope(result.receipt.metadata.as_ref()),
            Some(CHIO_HTTP_STATUS_SCOPE_DECISION)
        );
    }

    #[test]
    fn evaluate_chio_request_signed_denies_unsupported_approval_sets() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Get,
            operation_id: Some("listPets".to_string()),
            policy: PolicyDecision::SessionAllow,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let mut request = ChioHttpRequest::new(
            "req-unsupported-approvals".to_string(),
            HttpMethod::Get,
            "/pets".to_string(),
            "/pets".to_string(),
            CallerIdentity::anonymous(),
        );
        request.approval_tokens = Some(serde_json::json!([
            { "id": "approval-a" },
            { "id": "approval-b" }
        ]));

        let result = evaluator.evaluate_chio_request(request, None).test_unwrap();

        assert!(result.verdict.is_denied());
        assert!(result.receipt.verifies_under_custody());
        assert!(result.receipt.evidence[0]
            .details
            .as_deref()
            .is_some_and(|details| details.contains(
                "HTTP authority projection does not support authorization field approval_tokens"
            )));
    }

    #[test]
    fn evaluate_chio_request_denies_spoofed_tool_identity_on_http_route() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let capability = signed_capability_token_json_with_scope(
            &keypair,
            "cap-math-only",
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "math".to_string(),
                    tool_name: "double".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
        );

        let mut request = ChioHttpRequest::new(
            "req-sidecar-spoofed-tool".to_string(),
            HttpMethod::Post,
            "/pets".to_string(),
            "/pets".to_string(),
            CallerIdentity::anonymous(),
        );
        request.tool_server = Some("math".to_string());
        request.tool_name = Some("double".to_string());
        request.arguments = Some(serde_json::json!({ "value": 1 }));
        request.body_hash = Some("pet-body".to_string());
        request.body_length = 8;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_denied());
        assert!(result.receipt.capability_id.is_none());
        assert!(result.receipt.evidence[0]
            .details
            .as_deref()
            .is_some_and(|details| {
                details.contains("capability does not authorize tool authorize_http_request")
            }));
    }

    #[test]
    fn evaluate_denies_get_reserved_tools_path_without_capability() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let result = evaluator
            .evaluate(
                HttpMethod::Get,
                "/chio/tools/billing/read",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();

        assert!(result.verdict.is_denied());
        assert!(result.receipt.capability_id.is_none());
        assert_eq!(
            result.receipt.evidence[0].details.as_deref(),
            Some("side-effect route requires a valid capability token")
        );
    }

    #[test]
    fn evaluate_chio_request_allows_reserved_tools_path_context() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let capability = signed_capability_token_json_with_scope(
            &keypair,
            "cap-matrix-read",
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "matrix".to_string(),
                    tool_name: "files.read".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
        );

        let mut request = ChioHttpRequest::new(
            "req-sidecar-matrix-tool".to_string(),
            HttpMethod::Post,
            "/chio/tools/matrix/files.read".to_string(),
            "/chio/tools/matrix/files.read".to_string(),
            CallerIdentity::anonymous(),
        );
        request.tool_server = Some("matrix".to_string());
        request.tool_name = Some("files.read".to_string());
        request.arguments = Some(serde_json::json!({ "path": "/tmp/a" }));
        request.body_hash = Some("tool-body".to_string());
        request.body_length = 8;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_allowed());
        assert_eq!(
            result.receipt.capability_id.as_deref(),
            Some("cap-matrix-read")
        );
    }

    #[test]
    fn evaluate_chio_request_denies_unmatched_http_path_with_spoofed_synthetic_pattern() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let capability = signed_capability_token_json_with_scope(
            &keypair,
            "cap-matrix-admin-delete",
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "matrix".to_string(),
                    tool_name: "admin.delete".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
        );

        let mut request = ChioHttpRequest::new(
            "req-unmatched-spoofed-synthetic-pattern".to_string(),
            HttpMethod::Post,
            "matrix:admin.delete".to_string(),
            "/admin/delete".to_string(),
            CallerIdentity::anonymous(),
        );
        request.tool_server = Some("matrix".to_string());
        request.tool_name = Some("admin.delete".to_string());
        request.arguments = Some(serde_json::json!({ "path": "/tmp/a" }));
        request.body_hash = Some("tool-body".to_string());
        request.body_length = 8;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_denied());
        assert_eq!(result.receipt.route_pattern, "/admin/delete");
        assert!(result.receipt.capability_id.is_none());
        assert_eq!(result.receipt.evidence[0].guard_name, "RouteGuard");
        assert_eq!(
            result.receipt.evidence[0].details.as_deref(),
            Some("route is not registered in local policy")
        );
    }

    #[test]
    fn evaluate_chio_request_denies_capability_for_different_tool_identity() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let capability = signed_capability_token_json_with_scope(
            &keypair,
            "cap-tool-scope",
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "math".to_string(),
                    tool_name: "double".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: Vec::new(),
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
        );

        let mut request = ChioHttpRequest::new(
            "req-sidecar-tool-mismatch".to_string(),
            HttpMethod::Post,
            "/chio/tools/math/increment".to_string(),
            "/chio/tools/math/increment".to_string(),
            CallerIdentity::anonymous(),
        );
        request.tool_server = Some("math".to_string());
        request.tool_name = Some("increment".to_string());
        request.arguments = Some(serde_json::json!({ "value": 1 }));
        request.body_hash = Some("tool-body".to_string());
        request.body_length = 1;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_denied());
        assert_eq!(
            result.receipt.evidence[0].details.as_deref(),
            Some("capability does not authorize tool increment on server math")
        );
    }

    #[test]
    fn evaluate_chio_request_allows_model_constrained_capability_when_metadata_matches() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let capability = signed_capability_token_json_with_scope(
            &keypair,
            "cap-model-scope",
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "math".to_string(),
                    tool_name: "double".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![Constraint::ModelConstraint {
                        allowed_model_ids: vec!["gpt-5".to_string()],
                        min_safety_tier: Some(ModelSafetyTier::Standard),
                    }],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
        );

        let mut request = ChioHttpRequest::new(
            "req-model-scope".to_string(),
            HttpMethod::Post,
            "/chio/tools/math/double".to_string(),
            "/chio/tools/math/double".to_string(),
            CallerIdentity::anonymous(),
        );
        request.tool_server = Some("math".to_string());
        request.tool_name = Some("double".to_string());
        request.arguments = Some(serde_json::json!({ "value": 2 }));
        request.model_metadata = Some(ModelMetadata {
            model_id: "gpt-5".to_string(),
            safety_tier: Some(ModelSafetyTier::Standard),
            provider: Some("openai".to_string()),
            provenance_class: ProvenanceEvidenceClass::Asserted,
        });
        request.body_hash = Some("tool-body".to_string());
        request.body_length = 1;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_allowed());
        assert_eq!(
            result.receipt.capability_id.as_deref(),
            Some("cap-model-scope")
        );
    }

    #[test]
    fn evaluate_chio_request_allows_capability_from_configured_external_issuer() {
        let external_issuer = external_issuer();
        let evaluator = RequestEvaluator::new_ephemeral_with_trusted_capability_issuers(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
            vec![test_custody::issuer_key()],
        )
        .test_unwrap();
        let capability = signed_capability_token_json(&external_issuer, "cap-external");

        let mut request = ChioHttpRequest::new(
            "req-external-issuer".to_string(),
            HttpMethod::Post,
            "/pets".to_string(),
            "/pets".to_string(),
            CallerIdentity::anonymous(),
        );
        request.body_hash = Some("body".to_string());
        request.body_length = 1;

        let result = evaluator
            .evaluate_chio_request(request, Some(&capability))
            .test_unwrap();

        assert!(result.verdict.is_allowed());
        assert_eq!(
            result.receipt.capability_id.as_deref(),
            Some("cap-external")
        );
    }

    #[test]
    fn evaluate_post_denied_without_capability() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let result = evaluator
            .evaluate(
                HttpMethod::Post,
                "/pets",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_denied());
        assert_eq!(result.receipt.response_status, 403);
        assert!(result.receipt.verifies_under_custody());
        assert_eq!(
            http_status_scope(result.receipt.metadata.as_ref()),
            Some(CHIO_HTTP_STATUS_SCOPE_DECISION)
        );
    }

    #[test]
    fn evaluate_post_allowed_with_capability() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let mut headers = HashMap::new();
        headers.insert(
            "X-Chio-Capability".to_string(),
            signed_capability_token_json(&keypair, "cap-123"),
        );

        let result = evaluator
            .evaluate(
                HttpMethod::Post,
                "/pets",
                &HashMap::new(),
                &headers,
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_allowed());
        assert_eq!(result.receipt.capability_id.as_deref(), Some("cap-123"));
        assert_eq!(
            http_status_scope(result.receipt.metadata.as_ref()),
            Some(CHIO_HTTP_STATUS_SCOPE_DECISION)
        );
    }

    #[test]
    fn evaluate_post_accepts_case_insensitive_capability_header() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let mut headers = HashMap::new();
        headers.insert(
            "X-CHIO-CAPABILITY".to_string(),
            signed_capability_token_json(&keypair, "cap-uppercase"),
        );

        let result = evaluator
            .evaluate(
                HttpMethod::Post,
                "/pets",
                &HashMap::new(),
                &headers,
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_allowed());
        assert_eq!(
            result.receipt.capability_id.as_deref(),
            Some("cap-uppercase")
        );
    }

    #[test]
    fn finalize_receipt_rebinds_status_and_links_decision_receipt() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Get,
            operation_id: Some("listPets".to_string()),
            policy: PolicyDecision::SessionAllow,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let decision = evaluator
            .evaluate(
                HttpMethod::Get,
                "/pets",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap()
            .receipt;
        let final_receipt = evaluator.finalize_receipt(&decision, 204).test_unwrap();

        assert_ne!(final_receipt.id, decision.id);
        assert_eq!(final_receipt.response_status, 204);
        assert_eq!(
            http_status_scope(final_receipt.metadata.as_ref()),
            Some(CHIO_HTTP_STATUS_SCOPE_FINAL)
        );
        assert_eq!(
            final_receipt
                .metadata
                .as_ref()
                .and_then(|meta| meta.get(CHIO_DECISION_RECEIPT_ID_KEY))
                .and_then(|value| value.as_str()),
            Some(decision.id.as_str())
        );
        assert!(final_receipt.verifies_under_custody());
    }

    #[test]
    fn path_matching_trailing_slash_mismatch() {
        // Trailing slash should NOT match if pattern has no trailing slash
        assert!(!path_matches_pattern("/pets/", "/pets"));
        assert!(!path_matches_pattern("/pets", "/pets/"));
    }

    #[test]
    fn path_matching_double_slashes() {
        // Double slashes produce empty segments, should not match normal paths
        assert!(!path_matches_pattern("//pets", "/pets"));
    }

    #[test]
    fn path_matching_case_sensitivity() {
        // Path matching should be case-sensitive
        assert!(!path_matches_pattern("/Pets", "/pets"));
        assert!(path_matches_pattern("/Pets", "/Pets"));
    }

    #[test]
    fn path_matching_multiple_params() {
        assert!(path_matches_pattern(
            "/orgs/123/members/456",
            "/orgs/{orgId}/members/{memberId}"
        ));
        assert!(!path_matches_pattern(
            "/orgs/123/members",
            "/orgs/{orgId}/members/{memberId}"
        ));
    }

    #[test]
    fn path_matching_root() {
        assert!(path_matches_pattern("/", "/"));
        assert!(!path_matches_pattern("/pets", "/"));
    }

    #[test]
    fn extract_api_key_caller() {
        let mut headers = HashMap::new();
        headers.insert("X-API-Key".to_string(), "my-api-key-value".to_string());
        let caller = caller_identity_from_headers(&headers);
        assert!(caller.subject.starts_with("apikey:"));
        assert!(matches!(caller.auth_method, AuthMethod::ApiKey { .. }));
    }

    #[test]
    fn evaluate_with_body_hash() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/data".to_string(),
            method: HttpMethod::Get,
            operation_id: Some("getData".to_string()),
            policy: PolicyDecision::SessionAllow,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        let result = evaluator
            .evaluate(
                HttpMethod::Get,
                "/data",
                &HashMap::new(),
                &HashMap::new(),
                Some("bodyhash123".to_string()),
                1024,
            )
            .test_unwrap();
        assert!(result.verdict.is_allowed());
        assert!(result.receipt.verifies_under_custody());
    }

    #[test]
    fn fallback_policy_for_unmatched_route() {
        let keypair = own_capability_signer();
        let evaluator = RequestEvaluator::new_ephemeral(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);

        // Unknown routes remain denied even with the local read opt-in.
        let result = evaluator
            .evaluate(
                HttpMethod::Get,
                "/unknown",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_denied());

        // DELETE to unknown route should be denied (side-effect method)
        let result = evaluator
            .evaluate(
                HttpMethod::Delete,
                "/unknown",
                &HashMap::new(),
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();
        assert!(result.verdict.is_denied());
    }

    #[test]
    fn evaluate_invalid_capability_denied_fail_closed() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/pets".to_string(),
            method: HttpMethod::Post,
            operation_id: Some("createPet".to_string()),
            policy: PolicyDecision::DenyByDefault,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let mut headers = HashMap::new();
        headers.insert("X-Chio-Capability".to_string(), "not-json".to_string());

        let result = evaluator
            .evaluate(
                HttpMethod::Post,
                "/pets",
                &HashMap::new(),
                &headers,
                None,
                0,
            )
            .test_unwrap();

        assert!(result.verdict.is_denied());
        assert!(result.receipt.capability_id.as_deref().is_none());
    }

    #[test]
    fn evaluate_query_parameters_affect_content_hash() {
        let keypair = own_capability_signer();
        let routes = vec![RouteEntry {
            pattern: "/search".to_string(),
            method: HttpMethod::Get,
            operation_id: Some("search".to_string()),
            policy: PolicyDecision::SessionAllow,
        }];
        let evaluator = RequestEvaluator::new_ephemeral(
            routes,
            test_custody::signers().http_authority_signers(),
            "test-policy".to_string(),
        )
        .test_unwrap()
        .with_anonymous_reads(true);
        let mut query_a = HashMap::new();
        query_a.insert("q".to_string(), "cats".to_string());
        let mut query_b = HashMap::new();
        query_b.insert("q".to_string(), "dogs".to_string());

        let result_a = evaluator
            .evaluate(
                HttpMethod::Get,
                "/search",
                &query_a,
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();
        let result_b = evaluator
            .evaluate(
                HttpMethod::Get,
                "/search",
                &query_b,
                &HashMap::new(),
                None,
                0,
            )
            .test_unwrap();

        assert_ne!(result_a.receipt.content_hash, result_b.receipt.content_hash);
    }

    #[test]
    fn inbound_authority_http_projection_cannot_downgrade_required_proof() {
        let issuer = external_issuer();
        let mut grant = chio_http_core::http_authority_tool_grant();
        grant.dpop_required = Some(true);
        let token = signed_capability_token_json_with_scope(
            &issuer,
            "proof-bound-http",
            ChioScope {
                grants: vec![grant],
                ..ChioScope::default()
            },
        );
        let evaluator = RequestEvaluator::new_ephemeral_with_trusted_capability_issuers(
            registered_test_routes(),
            test_custody::signers().http_authority_signers(),
            "local".into(),
            vec![test_custody::issuer_key()],
        )
        .test_unwrap();
        let result = evaluator
            .evaluate(
                HttpMethod::Post,
                "/pets",
                &HashMap::new(),
                &HashMap::from([("x-chio-capability".into(), token)]),
                None,
                0,
            )
            .test_unwrap();
        assert!(matches!(result.verdict, Verdict::Deny { .. }));
        assert_eq!(result.receipt.capability_id, None);
    }
}
