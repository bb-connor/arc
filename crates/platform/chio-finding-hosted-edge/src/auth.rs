use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chio_core_types::capability::scope::Operation;
use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::{
    canonical_json_bytes, sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey,
    RoleKeyResolver,
};
use chio_finding_market_port::{
    HostedCapabilityAdmission, HostedCapabilityAdmissionOutcome, HostedMarketPortError,
    HostedPrincipal, HostedPrincipalRole, HostedTenantId,
};
use chio_kernel::dpop::authority::{DpopReplayAuthority, VerifiedDpopReplayProof};
use chio_kernel::dpop::{verify_dpop_proof_stateless, DpopError, DpopInvocation, DpopProof};
use chio_kernel::KernelError;
use hmac::{Hmac, Mac as _};
use serde::Serialize;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use url::Url;
use zeroize::{Zeroize as _, Zeroizing};

use crate::HostedEdgeError;

const API_KEY_HMAC_DOMAIN: &[u8] = b"chio.finding.hosted.api-key.v1\0";
const MAX_API_KEY_ID_BYTES: usize = 128;
const MAX_API_KEY_SECRET_BYTES: usize = 256;
const MIN_PEPPER_BYTES: usize = 32;
const MAX_PEPPER_BYTES: usize = 4_096;

/// Credential families the edge accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedAuthMethod {
    CapabilityDpop,
    ApiKey,
}

/// Which credential families one tenant may authenticate with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedTenantAuthPolicy {
    pub tenant_id: HostedTenantId,
    pub allowed_methods: BTreeSet<HostedAuthMethod>,
}

impl HostedTenantAuthPolicy {
    /// Fail closed unless at least one method is allowed.
    pub fn validate(&self) -> Result<(), HostedEdgeError> {
        if self.allowed_methods.is_empty() || self.allowed_methods.len() > 2 {
            return Err(HostedEdgeError::Configuration);
        }
        Ok(())
    }
}

/// Authenticator configuration: pinned capability authorities, the DPoP
/// replay authority every proof must name, per-tenant nonce capacity, and the
/// per-tenant method policies. A tenant allowing capability DPoP requires the
/// replay authority. Its identifiers are validated labels bound into the
/// signed proof; replay custody is the durable nonce store behind the
/// repository. Validated in full at construction.
#[derive(Clone, Debug)]
pub struct HostedAuthenticatorConfig {
    pub deployment_id: String,
    pub public_endpoint: String,
    pub capability_authorities: Vec<PublicKey>,
    pub maximum_capability_ttl_secs: u64,
    pub dpop_replay_authority: Option<DpopReplayAuthority>,
    pub dpop_nonce_capacity_per_tenant: u64,
    pub tenant_policies: Vec<HostedTenantAuthPolicy>,
}

impl HostedAuthenticatorConfig {
    fn validate(&self) -> Result<DisjointRoleKeys, HostedEdgeError> {
        if !valid_identifier(&self.deployment_id, 256)
            || self.capability_authorities.is_empty()
            || self.capability_authorities.len() > 128
            || !(30..=3_600).contains(&self.maximum_capability_ttl_secs)
            || self
                .dpop_replay_authority
                .as_ref()
                .is_some_and(|authority| {
                    !(5..=300).contains(&authority.proof_ttl_secs())
                        || authority.max_clock_skew_secs() > 60
                })
            || !(1_000..=10_000_000).contains(&self.dpop_nonce_capacity_per_tenant)
            || self.tenant_policies.is_empty()
            || self.tenant_policies.len() > 10_000
        {
            return Err(HostedEdgeError::Configuration);
        }
        parse_public_endpoint(&self.public_endpoint)?;
        let authorities = DisjointRoleKeys::from_pins(
            self.capability_authorities
                .iter()
                .cloned()
                .map(|key| (AuthorityRole::Capability, key)),
        )
        .map_err(|_| HostedEdgeError::Configuration)?;
        let mut tenants = BTreeSet::new();
        for policy in &self.tenant_policies {
            policy.validate()?;
            if policy
                .allowed_methods
                .contains(&HostedAuthMethod::CapabilityDpop)
                && self.dpop_replay_authority.is_none()
            {
                return Err(HostedEdgeError::Configuration);
            }
            if !tenants.insert(policy.tenant_id.as_str()) {
                return Err(HostedEdgeError::Configuration);
            }
        }
        Ok(authorities)
    }
}

/// One presented credential; secrets never appear in Debug output.
pub enum HostedAuthCredential {
    CapabilityDpop {
        capability: Box<CapabilityToken>,
        proof: Box<DpopProof>,
    },
    ApiKey {
        key_id: String,
        secret: String,
    },
}

impl HostedAuthCredential {
    const fn method(&self) -> HostedAuthMethod {
        match self {
            Self::CapabilityDpop { .. } => HostedAuthMethod::CapabilityDpop,
            Self::ApiKey { .. } => HostedAuthMethod::ApiKey,
        }
    }
}

impl fmt::Debug for HostedAuthCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapabilityDpop { .. } => formatter.write_str("CapabilityDpop([REDACTED])"),
            Self::ApiKey { key_id, .. } => formatter
                .debug_struct("ApiKey")
                .field("key_id", key_id)
                .field("secret", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Everything one authentication decision consumes: the tenant, the
/// governed action, the exact method/target/body digest the proof must
/// bind, the required role, and the credential.
#[derive(Debug)]
pub struct HostedAuthRequest {
    pub tenant_id: HostedTenantId,
    pub action: String,
    pub method: String,
    pub canonical_target: String,
    pub body_sha256: String,
    pub idempotency_key: Option<String>,
    pub required_role: HostedPrincipalRole,
    pub credential: HostedAuthCredential,
    pub now_unix_secs: u64,
}

/// The authenticated identity a request acts as, including the
/// credential that proved it and the current artifact signer identity.
/// This id provides no verification key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedAuthenticatedPrincipal {
    pub tenant_id: HostedTenantId,
    pub principal_id: String,
    pub role: HostedPrincipalRole,
    pub method: HostedAuthMethod,
    pub credential_id: String,
    pub artifact_signer: Option<KeyId>,
}

/// Derives the stored HMAC verifier for an API-key secret; the pepper
/// never leaves the implementation.
pub trait ApiKeyPepper: Send + Sync {
    fn hmac_verifier(
        &self,
        tenant_id: &HostedTenantId,
        key_id: &str,
        secret: &[u8],
    ) -> Result<String, HostedEdgeError>;
}

/// In-process pepper over one fixed byte string of bounded length.
pub struct StaticApiKeyPepper {
    bytes: Vec<u8>,
}

impl StaticApiKeyPepper {
    /// Fail closed unless the pepper length is inside the accepted bound.
    pub fn new(bytes: Vec<u8>) -> Result<Self, HostedEdgeError> {
        if !(MIN_PEPPER_BYTES..=MAX_PEPPER_BYTES).contains(&bytes.len()) {
            return Err(HostedEdgeError::Configuration);
        }
        Ok(Self { bytes })
    }
}

impl fmt::Debug for StaticApiKeyPepper {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticApiKeyPepper")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl Drop for StaticApiKeyPepper {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ApiKeyPepper for StaticApiKeyPepper {
    fn hmac_verifier(
        &self,
        tenant_id: &HostedTenantId,
        key_id: &str,
        secret: &[u8],
    ) -> Result<String, HostedEdgeError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.bytes)
            .map_err(|_| HostedEdgeError::Configuration)?;
        mac.update(API_KEY_HMAC_DOMAIN);
        mac.update(tenant_id.as_str().as_bytes());
        mac.update(b"\0");
        mac.update(key_id.as_bytes());
        mac.update(b"\0");
        mac.update(secret);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

pub use chio_finding_market_port::HostedAuthPort as HostedAuthRepository;

type SubjectResolvers = BTreeMap<HostedTenantId, Arc<dyn RoleKeyResolver + Send + Sync>>;

/// Authenticates hosted requests against the tenant method policies,
/// the pinned capability authorities, and the durable auth port.
pub struct HostedAuthenticator {
    config: HostedAuthenticatorConfig,
    public_endpoint: Url,
    authority_keys: DisjointRoleKeys,
    subject_resolvers: SubjectResolvers,
    policies: BTreeMap<String, BTreeSet<HostedAuthMethod>>,
    repository: Arc<dyn HostedAuthRepository>,
    pepper: Arc<dyn ApiKeyPepper>,
}

impl HostedAuthenticator {
    /// Validate the endpoint, issuer pins and tenant policies. DPoP also
    /// requires explicit Subject resolution for the requesting tenant.
    pub fn new(
        config: HostedAuthenticatorConfig,
        repository: Arc<dyn HostedAuthRepository>,
        pepper: Arc<dyn ApiKeyPepper>,
    ) -> Result<Self, HostedEdgeError> {
        let authority_keys = config.validate()?;
        let public_endpoint = parse_public_endpoint(&config.public_endpoint)?;
        let policies = config
            .tenant_policies
            .iter()
            .map(|policy| {
                (
                    policy.tenant_id.as_str().to_owned(),
                    policy.allowed_methods.clone(),
                )
            })
            .collect();
        Ok(Self {
            config,
            public_endpoint,
            authority_keys,
            subject_resolvers: SubjectResolvers::new(),
            policies,
            repository,
            pepper,
        })
    }

    /// Install independently enrolled Subject keys for one configured tenant.
    /// Provide each tenant's policy before serving. Without this enrollment
    /// no proof can authorize an admission. API-key access is independent.
    pub fn with_subject_resolver(
        mut self,
        tenant: &HostedTenantId,
        resolver: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Result<Self, HostedEdgeError> {
        if !self.policies.contains_key(tenant.as_str())
            || self.subject_resolvers.contains_key(tenant)
        {
            return Err(HostedEdgeError::Configuration);
        }
        self.subject_resolvers.insert(tenant.clone(), resolver);
        Ok(self)
    }

    /// Artifact verification uses the same tenant's explicitly enrolled keys
    /// even if an API key authenticated the request. This grants no method.
    pub(crate) fn subject_resolver(&self, tenant: &HostedTenantId) -> Option<&dyn RoleKeyResolver> {
        self.subject_resolvers
            .get(tenant)
            .map(|keys| keys.as_ref() as &dyn RoleKeyResolver)
    }

    /// Authenticate one request with nonreflective credential refusals. Durable
    /// integrity, capacity and dependency failures retain their service failure
    /// classes. DPoP admission consults the durable nonce store so replays fail
    /// across replicas.
    pub async fn authenticate(
        &self,
        request: HostedAuthRequest,
    ) -> Result<HostedAuthenticatedPrincipal, HostedEdgeError> {
        self.validate_request(&request)?;
        let allowed = self
            .policies
            .get(request.tenant_id.as_str())
            .ok_or(HostedEdgeError::AuthenticationFailed)?;
        let method = request.credential.method();
        if !allowed.contains(&method) {
            return Err(HostedEdgeError::AuthenticationFailed);
        }
        match &request.credential {
            HostedAuthCredential::CapabilityDpop { capability, proof } => {
                self.authenticate_capability(&request, capability, proof)
                    .await
            }
            HostedAuthCredential::ApiKey { key_id, secret } => {
                self.authenticate_api_key(&request, key_id, secret).await
            }
        }
    }

    fn validate_request(&self, request: &HostedAuthRequest) -> Result<(), HostedEdgeError> {
        if !valid_identifier(&request.action, 128)
            || !matches!(request.method.as_str(), "GET" | "POST" | "PUT" | "DELETE")
            || !target_belongs_to_endpoint(&request.canonical_target, &self.public_endpoint)
            || !valid_digest(&request.body_sha256)
            || request
                .idempotency_key
                .as_deref()
                .is_some_and(|value| !valid_identifier(value, 256))
            || request.now_unix_secs == 0
        {
            return Err(HostedEdgeError::InvalidRequest);
        }
        Ok(())
    }

    async fn authenticate_api_key(
        &self,
        request: &HostedAuthRequest,
        key_id: &str,
        secret: &str,
    ) -> Result<HostedAuthenticatedPrincipal, HostedEdgeError> {
        if !valid_identifier(key_id, MAX_API_KEY_ID_BYTES)
            || secret.len() > MAX_API_KEY_SECRET_BYTES
            || secret.chars().any(char::is_control)
        {
            return Err(HostedEdgeError::AuthenticationFailed);
        }
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(secret)
                .map_err(|_| HostedEdgeError::AuthenticationFailed)?,
        );
        if secret.len() != 32 {
            return Err(HostedEdgeError::AuthenticationFailed);
        }
        let record = self
            .repository
            .active_api_key(&request.tenant_id, key_id, request.now_unix_secs)
            .await
            .map_err(map_store)?
            .filter(|record| record.tenant_id == request.tenant_id && record.key_id == key_id)
            .ok_or(HostedEdgeError::AuthenticationFailed)?;
        let actual = self
            .pepper
            .hmac_verifier(&request.tenant_id, key_id, secret.as_slice())?;
        if record.verifier_sha256.len() != actual.len()
            || !bool::from(record.verifier_sha256.as_bytes().ct_eq(actual.as_bytes()))
        {
            return Err(HostedEdgeError::AuthenticationFailed);
        }
        if !record.allowed_actions.contains(&request.action) {
            return Err(HostedEdgeError::AuthorizationFailed);
        }
        let principal = self
            .repository
            .principal(&request.tenant_id, &record.principal_id)
            .await
            .map_err(map_store)?
            .filter(|principal| {
                principal.enabled
                    && principal.tenant_id == request.tenant_id
                    && principal.principal_id == record.principal_id
            })
            .ok_or(HostedEdgeError::AuthenticationFailed)?;
        require_role(&principal, request.required_role)?;
        Ok(HostedAuthenticatedPrincipal {
            tenant_id: request.tenant_id.clone(),
            principal_id: principal.principal_id,
            role: principal.role,
            method: HostedAuthMethod::ApiKey,
            credential_id: record.key_id,
            artifact_signer: principal.capability_key,
        })
    }

    async fn authenticate_capability(
        &self,
        request: &HostedAuthRequest,
        capability: &CapabilityToken,
        proof: &DpopProof,
    ) -> Result<HostedAuthenticatedPrincipal, HostedEdgeError> {
        verify_hosted_issuer(&self.authority_keys, capability, request.now_unix_secs)?;
        if capability
            .expires_at
            .checked_sub(capability.issued_at)
            .is_none_or(|ttl| ttl > self.config.maximum_capability_ttl_secs)
            || !capability.delegation_chain.is_empty()
            || !capability.caveats.is_empty()
            || capability.scope_attenuations.is_some()
            || capability.attenuation_proof.is_some()
            || capability.aggregate_invocation_budget.is_some()
            || capability.budget_share_bps.is_some()
            || !capability.scope.resource_grants.is_empty()
            || !capability.scope.prompt_grants.is_empty()
        {
            return Err(HostedEdgeError::AuthenticationFailed);
        }
        let expected_server = self.audience(&request.tenant_id);
        let matching: Vec<_> = capability
            .scope
            .grants
            .iter()
            .filter(|grant| {
                grant.server_id == expected_server
                    && grant.tool_name == request.action
                    && grant.operations == [Operation::Invoke]
                    && grant.constraints.is_empty()
                    && grant.dpop_required == Some(true)
                    && grant.max_cost_per_invocation.is_none()
                    && grant.max_total_cost.is_none()
            })
            .collect();
        if capability.scope.grants.len() != 1 || matching.len() != 1 {
            return Err(HostedEdgeError::AuthorizationFailed);
        }
        let max_invocations = matching[0]
            .max_invocations
            .filter(|value| *value > 0)
            .ok_or(HostedEdgeError::AuthorizationFailed)?;
        // The port checks current membership or an unexpired overlap for
        // this exact tenant, subject and time. During overlap the current
        // artifact signer in the returned row may already have rotated.
        let principal = self
            .repository
            .principal_by_capability_key(
                &request.tenant_id,
                &capability.subject,
                request.now_unix_secs,
            )
            .await
            .map_err(map_store)?
            .filter(|principal| principal.enabled && principal.tenant_id == request.tenant_id)
            .ok_or(HostedEdgeError::AuthenticationFailed)?;
        require_role(&principal, request.required_role)?;
        let action_hash = request_action_hash(request)?;
        let verified = verify_hosted_dpop(
            &self.config,
            request,
            capability,
            proof,
            &self.subject_resolvers,
            &expected_server,
            &action_hash,
        )?;
        let valid_through = verified.valid_through_unix_secs();
        let nonce_sha256 = sha256_hex(verified.nonce().as_bytes());
        let admission = self
            .repository
            .consume_capability_dpop_admission(
                &request.tenant_id,
                &HostedCapabilityAdmission {
                    capability_id: &capability.id,
                    nonce_sha256: &nonce_sha256,
                    // Only a mutation with a durable idempotency key may be
                    // resumed from its request binding. A read carries none,
                    // so reusing its proof stays a rejected replay.
                    request_sha256: request
                        .idempotency_key
                        .as_deref()
                        .map(|_| action_hash.as_str()),
                    valid_through,
                    max_invocations,
                    expires_at: capability.expires_at,
                    now: request.now_unix_secs,
                    tenant_nonce_capacity: self.config.dpop_nonce_capacity_per_tenant,
                },
            )
            .await
            .map_err(map_store)?;
        match admission {
            // A retry of the exact request this proof authorized resumes
            // rather than replays: its nonce and budget were already spent
            // on an effect that may have been cut short before it
            // committed, and the write it authorizes is idempotent.
            HostedCapabilityAdmissionOutcome::Admitted
            | HostedCapabilityAdmissionOutcome::RetriedSameRequest => {}
            HostedCapabilityAdmissionOutcome::Replay => {
                return Err(HostedEdgeError::ReplayRejected);
            }
            HostedCapabilityAdmissionOutcome::BudgetExceeded => {
                return Err(HostedEdgeError::AuthorizationFailed);
            }
        }
        Ok(HostedAuthenticatedPrincipal {
            tenant_id: request.tenant_id.clone(),
            principal_id: principal.principal_id,
            role: principal.role,
            method: HostedAuthMethod::CapabilityDpop,
            credential_id: capability.id.clone(),
            artifact_signer: principal.capability_key,
        })
    }

    fn audience(&self, tenant: &HostedTenantId) -> String {
        format!(
            "chio.finding.hosted/{}/{}@{}",
            self.config.deployment_id,
            tenant.as_str(),
            self.config.public_endpoint
        )
    }
}

fn parse_public_endpoint(value: &str) -> Result<Url, HostedEdgeError> {
    let endpoint = Url::parse(value).map_err(|_| HostedEdgeError::Configuration)?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.path() != "/"
        || endpoint.as_str().trim_end_matches('/') != value
    {
        return Err(HostedEdgeError::Configuration);
    }
    Ok(endpoint)
}

fn target_belongs_to_endpoint(value: &str, endpoint: &Url) -> bool {
    let Ok(target) = Url::parse(value) else {
        return false;
    };
    if target.scheme() != "https"
        || target.host_str().is_none()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.fragment().is_some()
        || target.as_str() != value
        || target.scheme() != endpoint.scheme()
        || target.host_str() != endpoint.host_str()
        || target.port_or_known_default() != endpoint.port_or_known_default()
    {
        return false;
    }
    target.path().starts_with('/')
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestActionBinding<'a> {
    schema: &'static str,
    tenant_id: &'a str,
    action: &'a str,
    method: &'a str,
    canonical_target: &'a str,
    body_sha256: &'a str,
    idempotency_key: Option<&'a str>,
}

fn request_action_hash(request: &HostedAuthRequest) -> Result<String, HostedEdgeError> {
    canonical_json_bytes(&RequestActionBinding {
        schema: "chio.finding.hosted-request-action.v1",
        tenant_id: request.tenant_id.as_str(),
        action: &request.action,
        method: &request.method,
        canonical_target: &request.canonical_target,
        body_sha256: &request.body_sha256,
        idempotency_key: request.idempotency_key.as_deref(),
    })
    .map(|bytes| sha256_hex(&bytes))
    .map_err(|_| HostedEdgeError::InvalidRequest)
}

fn verify_hosted_issuer(
    authorities: &DisjointRoleKeys,
    capability: &CapabilityToken,
    now: u64,
) -> Result<(), HostedEdgeError> {
    let issuer = authorities
        .resolve(AuthorityRole::Capability, &capability.issuer)
        .ok_or(HostedEdgeError::AuthenticationFailed)?;
    if !capability
        .verify_signature_at(&issuer, now)
        .map_err(|_| HostedEdgeError::AuthenticationFailed)?
    {
        return Err(HostedEdgeError::AuthenticationFailed);
    }
    Ok(())
}

fn verify_hosted_dpop(
    config: &HostedAuthenticatorConfig,
    request: &HostedAuthRequest,
    capability: &CapabilityToken,
    proof: &DpopProof,
    resolvers: &SubjectResolvers,
    expected_server: &str,
    action_hash: &str,
) -> Result<VerifiedDpopReplayProof, HostedEdgeError> {
    let authority = config
        .dpop_replay_authority
        .as_ref()
        .ok_or(HostedEdgeError::Configuration)?;
    if proof.body.agent_key_id != capability.subject || !valid_nonce(&proof.body.nonce) {
        return Err(HostedEdgeError::AuthenticationFailed);
    }
    // Capture exactly one tenant selection. Neither the presented proof
    // nor a stored artifact identity supplies the verification bytes.
    let subject = resolvers
        .get(&request.tenant_id)
        .and_then(|resolver| resolver.resolve(AuthorityRole::Subject, &capability.subject))
        .ok_or(HostedEdgeError::AuthenticationFailed)?;
    if subject.id() != capability.subject
        || subject.id() == capability.issuer
        || config
            .capability_authorities
            .iter()
            .any(|issuer| issuer.id() == subject.id() || issuer.as_bytes() == subject.as_bytes())
    {
        return Err(HostedEdgeError::AuthenticationFailed);
    }
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, subject)])
        .map_err(|_| HostedEdgeError::AuthenticationFailed)?;
    verify_dpop_proof_stateless(
        proof,
        DpopInvocation {
            capability,
            subject_keys: &pins,
            tool_server: expected_server,
            tool_name: &request.action,
            action_hash,
        },
        authority,
        request.now_unix_secs,
    )
    .map_err(|error| match error {
        KernelError::Dpop(DpopError::AuthorityMismatch) => HostedEdgeError::DpopAuthorityMismatch,
        _ => HostedEdgeError::AuthenticationFailed,
    })
}

fn require_role(
    principal: &HostedPrincipal,
    required: HostedPrincipalRole,
) -> Result<(), HostedEdgeError> {
    if principal.role != required {
        return Err(HostedEdgeError::AuthorizationFailed);
    }
    Ok(())
}

fn map_store(error: HostedMarketPortError) -> HostedEdgeError {
    match error {
        HostedMarketPortError::InvalidInput(source) => HostedEdgeError::InvalidCredential(source),
        HostedMarketPortError::CorruptInput(source) => HostedEdgeError::CorruptInput(source),
        HostedMarketPortError::Integrity => HostedEdgeError::IntegrityFailure,
        HostedMarketPortError::Capacity => HostedEdgeError::CapacityUnavailable,
        HostedMarketPortError::Unavailable
        | HostedMarketPortError::LeaseLost
        | HostedMarketPortError::RetentionHeld => HostedEdgeError::DependencyUnavailable,
        HostedMarketPortError::Invalid
        | HostedMarketPortError::Tenant
        | HostedMarketPortError::TenantNotFound
        | HostedMarketPortError::TenantDisabled
        | HostedMarketPortError::Conflict
        | HostedMarketPortError::NotFound => HostedEdgeError::AuthenticationFailed,
    }
}

fn valid_nonce(value: &str) -> bool {
    (16..=256).contains(&value.len())
        && value.trim() == value
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use chio_core::capability::scope::{ChioScope, ToolGrant};
    use chio_core::capability::token::CapabilityTokenBody;
    use chio_core::Keypair;
    use chio_core_types::crypto::RoleSigner;
    use chio_finding_market_port::HostedApiKeyRecord;
    use chio_kernel::dpop::{sign_dpop_proof, DpopProofBody, DPOP_SCHEMA};
    use std::sync::Mutex;

    struct MockRepository {
        principal: HostedPrincipal,
        overlap: Option<(KeyId, u64)>,
        key: HostedApiKeyRecord,
        nonce_fresh: Mutex<bool>,
        capability_available: Mutex<bool>,
    }

    #[async_trait]
    impl HostedAuthRepository for MockRepository {
        async fn principal_by_capability_key(
            &self,
            tenant: &HostedTenantId,
            key: &KeyId,
            now: u64,
        ) -> Result<Option<HostedPrincipal>, HostedMarketPortError> {
            let current = self.principal.capability_key == Some(*key);
            let overlapping = self
                .overlap
                .is_some_and(|(previous, through)| previous == *key && now <= through);
            Ok(
                // Route the lookup by its tenant even for the deliberately crossed response.
                (tenant == &self.key.tenant_id && (current || overlapping))
                    .then(|| self.principal.clone()),
            )
        }

        async fn principal(
            &self,
            _tenant: &HostedTenantId,
            _principal_id: &str,
        ) -> Result<Option<HostedPrincipal>, HostedMarketPortError> {
            Ok(Some(self.principal.clone()))
        }

        async fn active_api_key(
            &self,
            _tenant: &HostedTenantId,
            _key_id: &str,
            _now: u64,
        ) -> Result<Option<HostedApiKeyRecord>, HostedMarketPortError> {
            Ok(Some(self.key.clone()))
        }

        async fn consume_capability_dpop_admission(
            &self,
            _tenant: &HostedTenantId,
            _admission: &HostedCapabilityAdmission<'_>,
        ) -> Result<HostedCapabilityAdmissionOutcome, HostedMarketPortError> {
            let mut nonce_fresh = self
                .nonce_fresh
                .lock()
                .map_err(|_| HostedMarketPortError::Unavailable)?;
            if !*nonce_fresh {
                return Ok(HostedCapabilityAdmissionOutcome::Replay);
            }
            let capability_available = self
                .capability_available
                .lock()
                .map_err(|_| HostedMarketPortError::Unavailable)?;
            if !*capability_available {
                return Ok(HostedCapabilityAdmissionOutcome::BudgetExceeded);
            }
            *nonce_fresh = false;
            Ok(HostedCapabilityAdmissionOutcome::Admitted)
        }
    }

    fn tenant() -> HostedTenantId {
        HostedTenantId::new("tenant-a").unwrap_or_else(|_| unreachable!())
    }

    fn repository(pepper: &StaticApiKeyPepper, subject: &PublicKey) -> Arc<MockRepository> {
        let verifier = pepper
            .hmac_verifier(&tenant(), "key-a", &[0_u8; 32])
            .unwrap_or_default();
        Arc::new(MockRepository {
            overlap: None,
            principal: HostedPrincipal {
                tenant_id: tenant(),
                principal_id: "buyer-a".to_owned(),
                role: HostedPrincipalRole::Buyer,
                capability_key: Some(subject.id()),
                enabled: true,
                created_at: 1,
                updated_at: 1,
            },
            key: HostedApiKeyRecord {
                tenant_id: tenant(),
                key_id: "key-a".to_owned(),
                principal_id: "buyer-a".to_owned(),
                verifier_sha256: verifier,
                allowed_actions: ["finding.purchase".to_owned()].into_iter().collect(),
                active_from: 1,
                expires_at: 1_000,
                revoked_at: None,
                rotated_from_key_id: None,
                created_at: 1,
            },
            nonce_fresh: Mutex::new(true),
            capability_available: Mutex::new(true),
        })
    }

    fn replay_authority(id: &str, proof_ttl_secs: u64) -> DpopReplayAuthority {
        serde_json::from_value(serde_json::json!({
            "destination_store_uuid": "018f9878-7047-7abc-8c98-120dc65700ea",
            "dpop_authority_id": id,
            "expectation_id": "a".repeat(64),
            "proof_ttl_secs": proof_ttl_secs,
            "max_clock_skew_secs": 5
        }))
        .unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn capability_dpop_tenant_requires_a_bounded_replay_authority() {
        let authority = Keypair::generate();
        let subject = Keypair::generate();
        let pepper =
            Arc::new(StaticApiKeyPepper::new(vec![7; 32]).unwrap_or_else(|_| unreachable!()));
        for replay in [None, Some(replay_authority("hosted-dpop", 301))] {
            let mut config = config(authority.public_key());
            config.dpop_replay_authority = replay;
            let built = HostedAuthenticator::new(
                config,
                repository(&pepper, &subject.public_key()),
                pepper.clone(),
            );
            assert!(matches!(built, Err(HostedEdgeError::Configuration)));
        }
        let mut api_key_only = config(authority.public_key());
        api_key_only.dpop_replay_authority = None;
        api_key_only.tenant_policies[0].allowed_methods =
            [HostedAuthMethod::ApiKey].into_iter().collect();
        assert!(HostedAuthenticator::new(
            api_key_only,
            repository(&pepper, &subject.public_key()),
            pepper,
        )
        .is_ok());
    }

    fn config(authority: PublicKey) -> HostedAuthenticatorConfig {
        HostedAuthenticatorConfig {
            deployment_id: "deployment-a".to_owned(),
            public_endpoint: "https://market.example".to_owned(),
            capability_authorities: vec![authority],
            maximum_capability_ttl_secs: 300,
            dpop_replay_authority: Some(replay_authority("hosted-dpop", 60)),
            dpop_nonce_capacity_per_tenant: 1_000,
            tenant_policies: vec![HostedTenantAuthPolicy {
                tenant_id: tenant(),
                allowed_methods: [HostedAuthMethod::CapabilityDpop, HostedAuthMethod::ApiKey]
                    .into_iter()
                    .collect(),
            }],
        }
    }

    #[test]
    fn endpoint_validation_rejects_origin_and_path_confusion() {
        assert!(parse_public_endpoint("https://market.example/api").is_err());
        let endpoint = parse_public_endpoint("https://market.example");
        assert!(endpoint.is_ok());
        if let Ok(endpoint) = endpoint {
            assert!(target_belongs_to_endpoint(
                "https://market.example/v1/findings?limit=1",
                &endpoint
            ));
            assert!(!target_belongs_to_endpoint(
                "https://market.example.evil/v1/findings",
                &endpoint
            ));
            assert!(!target_belongs_to_endpoint(
                "https://market.example/v1/findings#unsigned",
                &endpoint
            ));
        }
        assert!(parse_public_endpoint("http://market.example").is_err());
        assert!(parse_public_endpoint("https://operator@market.example").is_err());
        assert!(parse_public_endpoint("https://market.example?mode=unsafe").is_err());
    }

    fn base_request(credential: HostedAuthCredential) -> HostedAuthRequest {
        HostedAuthRequest {
            tenant_id: tenant(),
            action: "finding.purchase".to_owned(),
            method: "POST".to_owned(),
            canonical_target: "https://market.example/v1/findings/a/purchases".to_owned(),
            body_sha256: sha256_hex(b"{}"),
            idempotency_key: Some("event-a".to_owned()),
            required_role: HostedPrincipalRole::Buyer,
            credential,
            now_unix_secs: 100,
        }
    }

    #[tokio::test]
    async fn api_key_secret_is_hmac_verified_without_fallback() {
        let authority = Keypair::generate();
        let subject = Keypair::generate();
        let pepper =
            Arc::new(StaticApiKeyPepper::new(vec![7; 32]).unwrap_or_else(|_| unreachable!()));
        let authenticator = HostedAuthenticator::new(
            config(authority.public_key()),
            repository(&pepper, &subject.public_key()),
            pepper,
        );
        assert!(authenticator.is_ok());
        if let Ok(authenticator) = authenticator {
            let accepted = authenticator
                .authenticate(base_request(HostedAuthCredential::ApiKey {
                    key_id: "key-a".to_owned(),
                    secret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                }))
                .await;
            assert!(accepted.is_ok());
            let rejected = authenticator
                .authenticate(base_request(HostedAuthCredential::ApiKey {
                    key_id: "key-a".to_owned(),
                    secret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE".to_owned(),
                }))
                .await;
            assert_eq!(rejected, Err(HostedEdgeError::AuthenticationFailed));
        }
    }

    fn resolver(role: AuthorityRole, key: PublicKey) -> Arc<dyn RoleKeyResolver + Send + Sync> {
        Arc::new(DisjointRoleKeys::from_pins([(role, key)]).unwrap_or_else(|_| unreachable!()))
    }

    #[test]
    fn subject_enrollment_is_tenant_scoped_and_does_not_grant_dpop(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let authority = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let pepper = Arc::new(StaticApiKeyPepper::new(vec![7; 32])?);
        let build = |config| {
            HostedAuthenticator::new(config, repository(&pepper, &subject), pepper.clone())
        };
        let subjects = resolver(AuthorityRole::Subject, subject.clone());
        let mut policy = config(authority.public_key());
        let other = HostedTenantId::new("tenant-b")?;
        assert!(matches!(
            build(policy.clone())?.with_subject_resolver(&other, subjects.clone()),
            Err(HostedEdgeError::Configuration)
        ));
        let configured =
            build(policy.clone())?.with_subject_resolver(&tenant(), subjects.clone())?;
        assert!(configured.subject_resolver(&other).is_none());
        assert!(matches!(
            configured.with_subject_resolver(&tenant(), subjects.clone()),
            Err(HostedEdgeError::Configuration)
        ));
        policy.dpop_replay_authority = None;
        policy.tenant_policies[0].allowed_methods =
            [HostedAuthMethod::ApiKey].into_iter().collect();
        let api = build(policy)?;
        assert!(api.subject_resolver(&tenant()).is_none());
        let api = api.with_subject_resolver(&tenant(), subjects)?;
        let pin = api
            .subject_resolver(&tenant())
            .and_then(|r| r.resolve(AuthorityRole::Subject, &subject.id()))
            .ok_or(HostedEdgeError::AuthenticationFailed)?;
        assert_eq!(pin.as_bytes(), subject.as_bytes());
        assert_eq!(
            api.policies.get(tenant().as_str()),
            Some(&BTreeSet::from([HostedAuthMethod::ApiKey]))
        );
        Ok(())
    }

    #[test]
    fn hosted_dpop_requires_an_independent_subject_before_admission(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let principal = subject.public_key();
        let policy = config(issuer.public_key());
        let request = base_request(HostedAuthCredential::ApiKey {
            key_id: "unused".into(),
            secret: "unused".into(),
        });
        let server = "chio.finding.hosted/deployment-a/tenant-a@https://market.example";
        let action_hash = request_action_hash(&request)?;
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "capability-a".into(),
                issuer: issuer.public_key().id(),
                subject: principal.id(),
                scope: ChioScope::default(),
                issued_at: 90,
                expires_at: 200,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
        )?;
        let issuers = policy.validate()?;
        verify_hosted_issuer(&issuers, &capability, 90)?;
        verify_hosted_issuer(&issuers, &capability, 199)?;
        for time in [89, 200] {
            assert_eq!(
                verify_hosted_issuer(&issuers, &capability, time),
                Err(HostedEdgeError::AuthenticationFailed)
            );
        }
        let mut duplicate = policy.clone();
        duplicate
            .capability_authorities
            .push(policy.capability_authorities[0].clone());
        assert!(matches!(
            duplicate.validate(),
            Err(HostedEdgeError::Configuration)
        ));
        let wrong_role = DisjointRoleKeys::from_pins([(
            AuthorityRole::Subject,
            policy.capability_authorities[0].clone(),
        )])?;
        let foreign_issuer = config(Keypair::generate().public_key()).validate()?;
        for pins in [&wrong_role, &foreign_issuer] {
            assert_eq!(
                verify_hosted_issuer(pins, &capability, request.now_unix_secs),
                Err(HostedEdgeError::AuthenticationFailed)
            );
        }
        let mut tampered_capability = capability.clone();
        tampered_capability.expires_at += 1;
        assert_eq!(
            verify_hosted_issuer(&issuers, &tampered_capability, request.now_unix_secs),
            Err(HostedEdgeError::AuthenticationFailed)
        );
        let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(subject));
        let proof = sign_dpop_proof(
            DpopProofBody {
                replay_authority: replay_authority("hosted-dpop", 60).proof_authority(),
                schema: DPOP_SCHEMA.into(),
                capability_id: capability.id.clone(),
                tool_server: server.into(),
                tool_name: request.action.clone(),
                action_hash: action_hash.clone(),
                nonce: "nonce-0000000001".into(),
                issued_at: 100,
                agent_key_id: principal.id(),
            },
            &signer,
        )?;
        let verify =
            |config: &HostedAuthenticatorConfig, keys: &SubjectResolvers, presented: &DpopProof| {
                verify_hosted_dpop(
                    config,
                    &request,
                    &capability,
                    presented,
                    keys,
                    server,
                    &action_hash,
                )
                .map(|verified| {
                    (
                        verified.valid_through_unix_secs(),
                        verified.nonce().to_owned(),
                    )
                })
            };
        let pins = SubjectResolvers::from([(
            tenant(),
            resolver(AuthorityRole::Subject, principal.clone()),
        )]);
        let pin = &pins;
        let refused = Err(HostedEdgeError::AuthenticationFailed);
        assert_eq!(
            verify(&policy, pin, &proof)?,
            (160, "nonce-0000000001".into())
        );
        assert_eq!(verify(&policy, &SubjectResolvers::new(), &proof), refused);
        for (bound_tenant, role, key) in [
            (
                HostedTenantId::new("tenant-b")?,
                AuthorityRole::Subject,
                principal.clone(),
            ),
            (tenant(), AuthorityRole::Receipt, principal.clone()),
            (
                tenant(),
                AuthorityRole::Subject,
                Keypair::generate().public_key(),
            ),
        ] {
            let wrong = SubjectResolvers::from([(bound_tenant, resolver(role, key))]);
            assert_eq!(verify(&policy, &wrong, &proof), refused);
        }
        struct Misdirected(PublicKey);
        impl RoleKeyResolver for Misdirected {
            fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
                Some(self.0.clone())
            }
        }
        let mut wrong = SubjectResolvers::new();
        wrong.insert(
            tenant(),
            Arc::new(Misdirected(Keypair::generate().public_key())),
        );
        assert_eq!(verify(&policy, &wrong, &proof), refused);
        let mut relabelled = proof.clone();
        relabelled.body.agent_key_id = Keypair::generate().public_key().id();
        assert_eq!(verify(&policy, pin, &relabelled), refused);
        let mut overlap = policy.clone();
        overlap.capability_authorities.push(principal.clone());
        assert_eq!(verify(&overlap, pin, &proof), refused);

        let mut foreign = policy.clone();
        foreign.dpop_replay_authority = Some(replay_authority("foreign-dpop", 60));
        assert_eq!(
            verify(&foreign, pin, &proof),
            Err(HostedEdgeError::DpopAuthorityMismatch)
        );
        let mut malformed = proof.clone();
        malformed.body.schema.clear();
        assert_eq!(verify(&foreign, pin, &malformed), refused);

        // Graphic ASCII is accepted by the kernel. This edge still requires
        // its narrower nonce alphabet before the durable store is consulted.
        let restricted = sign_dpop_proof(
            DpopProofBody {
                nonce: "nonce-000000000!".into(),
                ..proof.body.clone()
            },
            &signer,
        )?;
        assert_eq!(verify(&policy, pin, &restricted), refused);
        let mut tampered = proof.clone();
        tampered.body.nonce = "nonce-0000000002".into();
        assert_eq!(verify(&policy, pin, &tampered), refused);
        Ok(())
    }

    async fn check_current_subject_and_tenant(
        issuer_config: &HostedAuthenticatorConfig,
        pepper: &Arc<StaticApiKeyPepper>,
        subject: &PublicKey,
        present: impl Fn() -> HostedAuthRequest,
    ) {
        for (crossed, api_only) in [(true, false), (false, true), (false, false)] {
            let mut rows = repository(pepper, subject);
            if crossed {
                Arc::get_mut(&mut rows)
                    .unwrap_or_else(|| unreachable!())
                    .principal
                    .tenant_id = HostedTenantId::new("tenant-b").unwrap_or_else(|_| unreachable!());
            }
            let mut policy = issuer_config.clone();
            if api_only {
                policy.tenant_policies[0].allowed_methods =
                    [HostedAuthMethod::ApiKey].into_iter().collect();
            }
            let host = HostedAuthenticator::new(policy, rows.clone(), pepper.clone())
                .and_then(|host| {
                    host.with_subject_resolver(
                        &tenant(),
                        resolver(AuthorityRole::Subject, subject.clone()),
                    )
                })
                .unwrap_or_else(|_| unreachable!());
            let result = host.authenticate(present()).await;
            if crossed || api_only {
                assert_eq!(result, Err(HostedEdgeError::AuthenticationFailed));
                assert!(rows.nonce_fresh.lock().is_ok_and(|fresh| *fresh));
            } else {
                assert_eq!(
                    result.as_ref().ok().and_then(|p| p.artifact_signer),
                    Some(subject.id())
                );
                assert!(rows.nonce_fresh.lock().is_ok_and(|fresh| !*fresh));
            }
        }
    }

    #[tokio::test]
    async fn capability_is_audience_action_body_role_and_replay_bound() {
        let authority = Keypair::generate();
        let subject = Keypair::generate();
        let pepper =
            Arc::new(StaticApiKeyPepper::new(vec![7; 32]).unwrap_or_else(|_| unreachable!()));
        let mut repository = repository(&pepper, &subject.public_key());
        // A valid overlap admits the old subject at its inclusive deadline.
        // The current artifact signer does not supply the old proof key.
        let current = Keypair::generate().public_key().id();
        let original = subject.public_key().id();
        let row = Arc::get_mut(&mut repository).unwrap_or_else(|| unreachable!());
        row.principal.capability_key = Some(current);
        row.overlap = Some((original, 100));
        let auth_repository: Arc<dyn HostedAuthRepository> = repository.clone();
        let policy = config(authority.public_key());
        let authenticator =
            HostedAuthenticator::new(policy.clone(), auth_repository, pepper.clone());
        assert!(authenticator.is_ok());
        if let Ok(authenticator) = authenticator {
            let audience = authenticator.audience(&tenant());
            let capability = CapabilityToken::sign(
                CapabilityTokenBody {
                    id: "capability-a".to_owned(),
                    issuer: authority.public_key().id(),
                    subject: subject.public_key().id(),
                    scope: ChioScope {
                        grants: vec![ToolGrant {
                            server_id: audience.clone(),
                            tool_name: "finding.purchase".to_owned(),
                            operations: vec![Operation::Invoke],
                            constraints: vec![],
                            max_invocations: Some(1),
                            max_cost_per_invocation: None,
                            max_total_cost: None,
                            dpop_required: Some(true),
                        }],
                        resource_grants: vec![],
                        prompt_grants: vec![],
                    },
                    issued_at: 90,
                    expires_at: 200,
                    delegation_chain: vec![],
                    aggregate_invocation_budget: None,
                },
                &RoleSigner::new(AuthorityRole::Capability, Arc::new(authority)),
            );
            assert!(capability.is_ok());
            if let Ok(capability) = capability {
                let unsigned = base_request(HostedAuthCredential::ApiKey {
                    key_id: "unused".to_owned(),
                    secret: "unused-unused-unused-unused-unused".to_owned(),
                });
                let action_hash = request_action_hash(&unsigned).unwrap_or_default();
                let body = DpopProofBody {
                    replay_authority: replay_authority("hosted-dpop", 60).proof_authority(),
                    schema: DPOP_SCHEMA.to_owned(),
                    capability_id: capability.id.clone(),
                    tool_server: audience,
                    tool_name: "finding.purchase".to_owned(),
                    action_hash,
                    nonce: "nonce-0000000001".to_owned(),
                    issued_at: 100,
                    agent_key_id: subject.public_key().id(),
                };
                let subject_key = subject.public_key();
                let subjects = resolver(AuthorityRole::Subject, subject_key.clone());
                let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(subject));
                let valid =
                    sign_dpop_proof(body.clone(), &signer).unwrap_or_else(|_| unreachable!());
                let present = || {
                    base_request(HostedAuthCredential::CapabilityDpop {
                        capability: Box::new(capability.clone()),
                        proof: Box::new(valid.clone()),
                    })
                };
                check_current_subject_and_tenant(&policy, &pepper, &subject_key, &present).await;
                assert_eq!(
                    authenticator.authenticate(present()).await,
                    Err(HostedEdgeError::AuthenticationFailed)
                );
                let authenticator = authenticator
                    .with_subject_resolver(&tenant(), subjects)
                    .unwrap_or_else(|_| unreachable!());
                let mut after_overlap = present();
                after_overlap.now_unix_secs = 101;
                assert_eq!(
                    authenticator.authenticate(after_overlap).await,
                    Err(HostedEdgeError::AuthenticationFailed)
                );
                assert!(repository.nonce_fresh.lock().is_ok_and(|fresh| *fresh));
                let foreign = sign_dpop_proof(
                    DpopProofBody {
                        replay_authority: replay_authority("foreign-dpop", 60).proof_authority(),
                        ..body.clone()
                    },
                    &signer,
                );
                assert!(foreign.is_ok());
                if let Ok(foreign) = foreign {
                    let rejected = authenticator
                        .authenticate(base_request(HostedAuthCredential::CapabilityDpop {
                            capability: Box::new(capability.clone()),
                            proof: Box::new(foreign),
                        }))
                        .await;
                    assert_eq!(rejected, Err(HostedEdgeError::DpopAuthorityMismatch));
                    assert_eq!(
                        HostedEdgeError::DpopAuthorityMismatch.code(),
                        "dpop_authority_mismatch"
                    );
                }
                let proof = sign_dpop_proof(body, &signer);
                assert!(proof.is_ok());
                if let Ok(proof) = proof {
                    let mut wrong_binding = base_request(HostedAuthCredential::CapabilityDpop {
                        capability: Box::new(capability.clone()),
                        proof: Box::new(proof.clone()),
                    });
                    wrong_binding.idempotency_key = Some("event-b".to_owned());
                    let rejected = authenticator.authenticate(wrong_binding).await;
                    assert_eq!(rejected, Err(HostedEdgeError::AuthenticationFailed));
                    assert!(repository.nonce_fresh.lock().is_ok_and(|fresh| *fresh));
                    assert!(repository
                        .capability_available
                        .lock()
                        .map(|mut available| *available = false)
                        .is_ok());
                    let budget_rejected = authenticator
                        .authenticate(base_request(HostedAuthCredential::CapabilityDpop {
                            capability: Box::new(capability.clone()),
                            proof: Box::new(proof.clone()),
                        }))
                        .await;
                    assert_eq!(budget_rejected, Err(HostedEdgeError::AuthorizationFailed));
                    assert!(repository
                        .capability_available
                        .lock()
                        .map(|mut available| *available = true)
                        .is_ok());
                    let accepted = authenticator
                        .authenticate(base_request(HostedAuthCredential::CapabilityDpop {
                            capability: Box::new(capability.clone()),
                            proof: Box::new(proof.clone()),
                        }))
                        .await;
                    assert!(accepted.is_ok());
                    assert_eq!(
                        accepted.as_ref().ok().and_then(|p| p.artifact_signer),
                        Some(current)
                    );
                    let replay = authenticator
                        .authenticate(base_request(HostedAuthCredential::CapabilityDpop {
                            capability: Box::new(capability),
                            proof: Box::new(proof),
                        }))
                        .await;
                    assert_eq!(replay, Err(HostedEdgeError::ReplayRejected));
                }
            }
        }
    }
}
