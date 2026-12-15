use chio_core::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core::capability::{
    caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA},
    runtime_attestation::RuntimeAttestationEvidence,
    scope::{ChioScope, Constraint},
    token::{CapabilityToken, CapabilityTokenBody, CHIO_CAPABILITY_SCHEMA},
};
#[cfg(test)]
use chio_core::crypto::Keypair;
use chio_core::crypto::{
    ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleSigner, Signer, SigningOutcome,
};
use std::sync::Arc;
use uuid::{NoContext, Timestamp, Uuid};

use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::KernelError;
use chio_security_types::ports::{IsolationEpochId, LineageId, SessionId, TenantId};
use chio_security_types::PrincipalId;

pub mod lifecycle;
pub mod replication;

mod aggregate;
pub use aggregate::validate_issued_aggregate_family_root_response;

mod export;
pub use export::{
    ensure_capability_export_schema, sign_capability_export_with, sign_reputation_credential_with,
    REPUTATION_CREDENTIAL_SCHEMA,
};

#[cfg(test)]
mod expiry_tests;

/// Compute an exact signed expiry before asking any backend to mint authority.
pub fn checked_capability_expiry(issued_at: u64, ttl_seconds: u64) -> Result<u64, KernelError> {
    issued_at.checked_add(ttl_seconds).ok_or_else(|| {
        KernelError::CapabilityIssuanceFailed(
            "capability expiry overflows the timestamp domain".to_owned(),
        )
    })
}

pub(crate) const DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS: u64 = 30;

/// Fallible wall-clock port used only for capability authority issuance.
/// A clock error denies issuance before any authority signing backend is used.
pub use chio_security_types::clock::{Clock, SystemClock};

pub use chio_security_types::clock::ClockError;

/// Authoritative tenant and capability-lineage binding for direct issuance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityIssuanceContext {
    pub tenant_id: TenantId,
    pub lineage_id: LineageId,
    pub session_id: Option<SessionId>,
    pub principal_id: Option<PrincipalId>,
    pub isolation_epoch_id: Option<IsolationEpochId>,
    pub context_generation: Option<u64>,
}

impl CapabilityIssuanceContext {
    #[must_use]
    pub fn authoritative_session(
        tenant_id: TenantId,
        lineage_id: LineageId,
        session_id: SessionId,
        principal_id: PrincipalId,
        isolation_epoch_id: IsolationEpochId,
        context_generation: u64,
    ) -> Self {
        Self {
            tenant_id,
            lineage_id,
            session_id: Some(session_id),
            principal_id: Some(principal_id),
            isolation_epoch_id: Some(isolation_epoch_id),
            context_generation: Some(context_generation),
        }
    }

    #[must_use]
    pub const fn tenant_lineage(tenant_id: TenantId, lineage_id: LineageId) -> Self {
        Self {
            tenant_id,
            lineage_id,
            session_id: None,
            principal_id: None,
            isolation_epoch_id: None,
            context_generation: None,
        }
    }
}

/// Immutable workload identity expected on capabilities returned by an
/// external authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityAuthorityWorkloadBinding {
    pub tenant_id: String,
    pub workload_id: String,
    pub server_id: String,
    pub signer_public_key: PublicKey,
}

/// Validate that the kernel can enforce the requested scope semantics.
///
/// Domain-specific table, column, row-count, SQL operation, content-review,
/// USD transaction and dual-approval constraints are temporarily unsupported.
/// A registered global guard does not establish enforcement of a narrower
/// grant. Issuance and admission reject these variants until grant-specific
/// enforcement is available, including when another grant would match.
pub fn ensure_capability_issuance_supported(scope: &ChioScope) -> Result<(), KernelError> {
    for constraint in scope.grants.iter().flat_map(|grant| &grant.constraints) {
        let name = match constraint {
            Constraint::TableAllowlist(_) => "TableAllowlist",
            Constraint::ColumnDenylist(_) => "ColumnDenylist",
            Constraint::MaxRowsReturned(_) => "MaxRowsReturned",
            Constraint::OperationClass(_) => "OperationClass",
            Constraint::ContentReviewTier(_) => "ContentReviewTier",
            Constraint::MaxTransactionAmountUsd(_) => "MaxTransactionAmountUsd",
            Constraint::RequireDualApproval(_) => "RequireDualApproval",
            // Keep this exhaustive so new variants require an explicit
            // enforcement decision before they can mint authority.
            Constraint::PathPrefix(_)
            | Constraint::DomainExact(_)
            | Constraint::DomainGlob(_)
            | Constraint::RegexMatch(_)
            | Constraint::MaxLength(_)
            | Constraint::MaxArgsSize(_)
            | Constraint::GovernedIntentRequired
            | Constraint::RequireApprovalAbove { .. }
            | Constraint::RequireCumulativeApprovalAbove { .. }
            | Constraint::SellerExact(_)
            | Constraint::MinimumRuntimeAssurance(_)
            | Constraint::MinimumAutonomyTier(_)
            | Constraint::Custom(_, _)
            | Constraint::AudienceAllowlist(_)
            | Constraint::ModelConstraint { .. }
            | Constraint::MemoryStoreAllowlist(_)
            | Constraint::MemoryWriteDenyPatterns(_)
            | Constraint::OutputDigestSha256(_)
            | Constraint::RequireFindingPurchase(_)
            | Constraint::RequireFindingRecovery(_) => continue,
        };
        return Err(KernelError::InvalidConstraint(format!(
            "unsupported capability constraint: {name}; grant-specific enforcement is unavailable"
        )));
    }
    Ok(())
}

/// Validate that an authority response is exactly the direct capability requested.
pub fn validate_issued_capability_response(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    now: chio_security_types::clock::UnixMillis,
) -> Result<(), KernelError> {
    let now = now.as_secs();
    validate_issued_capability_response_at(
        capability,
        requested_subject,
        requested_scope,
        requested_ttl_seconds,
        current_issuer,
        now,
        DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS,
    )
}

/// Validate a security-bound authority response against the supplied authority time.
pub fn validate_issued_capability_response_with_binding(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    expected_security_binding: Option<&CapabilitySecurityBinding>,
    now: chio_security_types::clock::UnixMillis,
) -> Result<(), KernelError> {
    let now = now.as_secs();
    validate_issued_capability_response_with_binding_at(
        capability,
        requested_subject,
        requested_scope,
        requested_ttl_seconds,
        current_issuer,
        now,
        DEFAULT_CAPABILITY_ISSUANCE_CLOCK_SKEW_SECONDS,
        expected_security_binding,
    )
}

/// Deterministically validate an issuance response against the request and current authority.
pub fn validate_issued_capability_response_at(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    now: u64,
    allowed_clock_skew_seconds: u64,
) -> Result<(), KernelError> {
    validate_issued_capability_response_with_binding_at(
        capability,
        requested_subject,
        requested_scope,
        requested_ttl_seconds,
        current_issuer,
        now,
        allowed_clock_skew_seconds,
        None,
    )
}

/// Deterministically validate a security-bound issuance response.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
pub fn validate_issued_capability_response_with_binding_at(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    now: u64,
    allowed_clock_skew_seconds: u64,
    expected_security_binding: Option<&CapabilitySecurityBinding>,
) -> Result<(), KernelError> {
    validate_issued_response_at(
        capability,
        requested_subject,
        requested_scope,
        requested_ttl_seconds,
        current_issuer,
        now,
        allowed_clock_skew_seconds,
        expected_security_binding,
        None,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn validate_issued_response_at(
    capability: &CapabilityToken,
    requested_subject: &PublicKey,
    requested_scope: &ChioScope,
    requested_ttl_seconds: u64,
    current_issuer: &PublicKey,
    now: u64,
    allowed_clock_skew_seconds: u64,
    expected_security_binding: Option<&CapabilitySecurityBinding>,
    aggregate_family_limit: Option<u32>,
) -> Result<(), KernelError> {
    // The caller resolves the Capability slot from the same request snapshot
    // used for issuance. A carried delegator key cannot supply this pin.
    if capability.issuer != current_issuer.id() {
        return Err(KernelError::UntrustedIssuer);
    }
    if !matches!(capability.verify_signature(current_issuer), Ok(true)) {
        return Err(KernelError::InvalidSignature);
    }
    aggregate::validate_requested_aggregate(capability, current_issuer, aggregate_family_limit)?;
    ensure_capability_issuance_supported(&capability.scope)?;
    if capability.subject != requested_subject.id() {
        return Err(KernelError::CapabilityIssuanceFailed(
            "issued capability subject does not match the requested subject".to_string(),
        ));
    }
    if capability.scope.has_cumulative_approval() {
        chio_core::capability::cumulative_approval::verify_cumulative_approval_constraints(
            capability,
            std::slice::from_ref(current_issuer),
            None,
        )
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
    }
    let mut issued_scope = capability.scope.clone();
    for grant in &mut issued_scope.grants {
        for constraint in &mut grant.constraints {
            if let chio_core::capability::scope::Constraint::RequireCumulativeApprovalAbove {
                cumulative_approval_root_binding,
                ..
            } = constraint
            {
                *cumulative_approval_root_binding = None;
            }
        }
    }
    let issued_scope = chio_core::canonical_json_bytes(&issued_scope)
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
    let requested_scope = chio_core::canonical_json_bytes(requested_scope)
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))?;
    if issued_scope != requested_scope {
        return Err(KernelError::CapabilityIssuanceFailed(
            "issued capability scope does not match the requested scope".to_string(),
        ));
    }
    if !capability.delegation_chain.is_empty() {
        return Err(KernelError::CapabilityIssuanceFailed(
            "issued capability must be direct".to_string(),
        ));
    }
    // Skew widens a comparison bound within the timestamp domain. Clamping
    // that upper bound admits no representable time beyond the allowed skew.
    let latest_issued_at = now.saturating_add(allowed_clock_skew_seconds);
    if capability.issued_at > latest_issued_at {
        return Err(KernelError::CapabilityIssuanceFailed(format!(
            "issued capability timestamp {} is too far in the future relative to {now}",
            capability.issued_at
        )));
    }
    if capability.expires_at <= now {
        return Err(KernelError::CapabilityIssuanceFailed(format!(
            "issued capability is already expired at {} relative to {now}",
            capability.expires_at
        )));
    }
    // Only the skew allowance clamps; an unrepresentable requested lifetime
    // is rejected just as it is by the issuing authorities.
    let latest_expires_at = checked_capability_expiry(now, requested_ttl_seconds)?
        .saturating_add(allowed_clock_skew_seconds);
    if capability.expires_at > latest_expires_at {
        return Err(KernelError::CapabilityIssuanceFailed(format!(
            "issued capability wall-clock expiry {} exceeds allowed maximum {latest_expires_at}",
            capability.expires_at
        )));
    }
    // verify_signature has already refused an empty or reversed window.
    if capability.expires_at > capability.issued_at.saturating_add(requested_ttl_seconds) {
        return Err(KernelError::CapabilityIssuanceFailed(format!(
            "issued capability lifetime {} exceeds requested TTL {requested_ttl_seconds}",
            capability.expires_at.saturating_sub(capability.issued_at)
        )));
    }
    let actual_security_binding = capability.security_binding().map_err(|error| {
        KernelError::CapabilityIssuanceFailed(format!(
            "issued capability security binding is invalid: {error}"
        ))
    })?;
    if actual_security_binding.as_ref() != expected_security_binding {
        return Err(KernelError::CapabilityIssuanceFailed(
            "issued capability security binding does not match the requested binding".to_string(),
        ));
    }
    Ok(())
}

pub trait CapabilityAuthority: Send + Sync {
    /// The selected signing identity. An unreadable identity is an error.
    fn authority_key_id(&self) -> Result<KeyId, KernelError>;

    /// Identity metadata only. Admission resolves the independent Capability
    /// policy in its request snapshot. An unreadable identity contributes no ID.
    fn trusted_key_ids(&self) -> Vec<KeyId> {
        self.authority_key_id()
            .map(|key| vec![key])
            .unwrap_or_default()
    }

    /// Deny use of a managed issuer outside its lifetime. The caller must
    /// first resolve the exact issuer under Capability in the request snapshot.
    /// Success here grants no trust and cannot add keys to that snapshot.
    fn check_issuer_lifecycle(
        &self,
        _issuer: &PublicKey,
        _issued_at: u64,
        _now: u64,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    fn workload_binding(&self) -> Option<CapabilityAuthorityWorkloadBinding> {
        None
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError>;

    /// Issue an explicitly requested delegation-family root. Authorities must
    /// opt in; legacy and remote implementations never silently omit the limit.
    fn issue_aggregate_family_root(
        &self,
        _subject: &PublicKey,
        _scope: ChioScope,
        _ttl_seconds: u64,
        _max_invocations: u32,
    ) -> Result<CapabilityToken, KernelError> {
        Err(KernelError::CapabilityIssuanceDenied(
            "this authority does not support aggregate family-root issuance".into(),
        ))
    }

    /// A plain issuer may only serve an unbound request without attestation.
    /// Authorities that authenticate evidence must implement this method.
    fn issue_capability_with_attestation(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        runtime_attestation: Option<RuntimeAttestationEvidence>,
    ) -> Result<CapabilityToken, KernelError> {
        if runtime_attestation.is_some() {
            return Err(KernelError::CapabilityIssuanceDenied(
                "this authority does not support runtime attestation".into(),
            ));
        }
        if self.workload_binding().is_some() {
            return Err(KernelError::CapabilityIssuanceDenied(
                "workload-bound capability issuance requires a security context".into(),
            ));
        }
        self.issue_capability(subject, scope, ttl_seconds)
    }

    /// Opt in explicitly to authenticate the context, workload and any supplied
    /// attestation. A contextual request cannot fall back to plain issuance.
    fn issue_capability_with_security_context(
        &self,
        _subject: &PublicKey,
        _scope: ChioScope,
        _ttl_seconds: u64,
        _runtime_attestation: Option<RuntimeAttestationEvidence>,
        _security_context: &CapabilityIssuanceContext,
    ) -> Result<CapabilityToken, KernelError> {
        Err(KernelError::CapabilityIssuanceDenied(
            "this authority does not support issuance with a security context".into(),
        ))
    }

    /// Sign a Capability-role export under the selected head. Only an
    /// authority that signs locally with its enrolled head opts in, and it
    /// must refuse a schema [`ensure_capability_export_schema`] refuses. The
    /// default refuses every export.
    fn sign_capability_export(
        &self,
        _schema_id: &str,
        _canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, KernelError> {
        Err(KernelError::CapabilityIssuanceDenied(
            "this authority does not sign Capability exports".into(),
        ))
    }

    /// Sign a reputation credential body under the selected head, as
    /// [`REPUTATION_CREDENTIAL_SCHEMA`] and nothing else. Only an authority
    /// that signs locally with its enrolled head opts in, through
    /// [`sign_reputation_credential_with`]. The default refuses.
    fn sign_reputation_credential(
        &self,
        _canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, KernelError> {
        Err(KernelError::CapabilityIssuanceDenied(
            "this authority does not sign reputation credentials".into(),
        ))
    }
}

pub fn capability_security_binding(
    issuance: &CapabilityIssuanceContext,
    workload: &CapabilityAuthorityWorkloadBinding,
) -> Result<CapabilitySecurityBinding, KernelError> {
    let session_id = issuance.session_id.as_ref().ok_or_else(|| {
        KernelError::CapabilityIssuanceDenied(
            "security-bound capability issuance requires a session".to_string(),
        )
    })?;
    let principal_id = issuance.principal_id.as_ref().ok_or_else(|| {
        KernelError::CapabilityIssuanceDenied(
            "security-bound capability issuance requires a principal".to_string(),
        )
    })?;
    let isolation_epoch_id = issuance.isolation_epoch_id.as_ref().ok_or_else(|| {
        KernelError::CapabilityIssuanceDenied(
            "security-bound capability issuance requires an isolation epoch".to_string(),
        )
    })?;
    let context_generation = issuance.context_generation.ok_or_else(|| {
        KernelError::CapabilityIssuanceDenied(
            "security-bound capability issuance requires a context generation".to_string(),
        )
    })?;
    if issuance.tenant_id.as_str() != workload.tenant_id {
        return Err(KernelError::CapabilityIssuanceDenied(
            "security-bound capability tenant does not match the authority workload".to_string(),
        ));
    }
    Ok(CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.to_string(),
        tenant_id: issuance.tenant_id.as_str().to_string(),
        lineage_id: issuance.lineage_id.as_str().to_string(),
        session_id: session_id.as_str().to_string(),
        principal_id: principal_id.as_str().to_string(),
        isolation_epoch_id: isolation_epoch_id.as_str().to_string(),
        context_generation,
        workload_id: workload.workload_id.clone(),
        server_id: workload.server_id.clone(),
        workload_signer_public_key: workload.signer_public_key.to_text(),
    })
}

/// A request-scoped view of the installed Capability slot. Construct this
/// from the same snapshot used to resolve the response verification key.
pub struct LocalCapabilityAuthority<'s> {
    snapshot: &'s KernelAuthoritySnapshot,
    clock: Arc<dyn Clock>,
}

impl<'s> LocalCapabilityAuthority<'s> {
    pub fn new(snapshot: &'s KernelAuthoritySnapshot) -> Self {
        Self::new_with_clock(snapshot, Arc::new(SystemClock))
    }

    pub fn new_with_clock(snapshot: &'s KernelAuthoritySnapshot, clock: Arc<dyn Clock>) -> Self {
        Self { snapshot, clock }
    }
}

pub(crate) fn capability_authority_now_unix_secs(clock: &dyn Clock) -> Result<u64, KernelError> {
    clock
        .unix_millis()
        .map(chio_security_types::clock::UnixMillis::as_secs)
        .map_err(|error| {
            KernelError::CapabilityIssuanceFailed(format!(
                "capability authority clock is unavailable: {error}"
            ))
        })
}

fn capability_id_at(now_unix_secs: u64) -> Result<String, KernelError> {
    const MAX_UUID_V7_UNIX_SECS: u64 = ((1_u64 << 48) - 1) / 1_000;
    if now_unix_secs > MAX_UUID_V7_UNIX_SECS {
        return Err(KernelError::CapabilityIssuanceFailed(
            "capability authority clock is outside the UUIDv7 timestamp range".to_string(),
        ));
    }
    let timestamp = Timestamp::from_unix(NoContext, now_unix_secs, 0);
    Ok(format!("cap-{}", Uuid::new_v7(timestamp)))
}

fn sign_capability(
    body: CapabilityTokenBody,
    signer: &RoleSigner,
) -> chio_core::error::Result<CapabilityToken> {
    if body.scope.has_cumulative_approval()
        && body.scope.grants.iter().any(|grant| {
            grant
                .operations
                .contains(&chio_core::capability::scope::Operation::Delegate)
        })
    {
        CapabilityToken::sign_cumulative_approval_family_root(body, signer)
    } else {
        CapabilityToken::sign(body, signer)
    }
}

impl CapabilityAuthority for LocalCapabilityAuthority<'_> {
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        self.snapshot
            .authorities()
            .key_id(AuthorityRole::Capability)
            .ok_or(KernelError::UntrustedIssuer)
    }

    fn issue_aggregate_family_root(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        max_invocations: u32,
    ) -> Result<CapabilityToken, KernelError> {
        ensure_capability_issuance_supported(&scope)?;
        let now = capability_authority_now_unix_secs(self.clock.as_ref())?;
        let body = CapabilityTokenBody {
            id: capability_id_at(now)?,
            issuer: self.authority_key_id()?,
            subject: subject.id(),
            scope,
            issued_at: now,
            expires_at: checked_capability_expiry(now, ttl_seconds)?,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        CapabilityToken::sign_aggregate_family_root(
            body,
            max_invocations,
            self.snapshot.authorities().capability(),
        )
        .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        ensure_capability_issuance_supported(&scope)?;
        let now = capability_authority_now_unix_secs(self.clock.as_ref())?;
        let body = CapabilityTokenBody {
            id: capability_id_at(now)?,
            issuer: self.authority_key_id()?,
            subject: subject.id(),
            scope,
            issued_at: now,
            expires_at: checked_capability_expiry(now, ttl_seconds)?,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };

        sign_capability(body, self.snapshot.authorities().capability())
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }
}

/// Capability authority that keeps signing custody behind a runtime backend.
///
/// Production keyring composition supplies a generation-fenced backend here so
/// capability tokens cannot bypass witnessed selector activation.
pub struct GovernedCapabilityAuthority {
    backend: RoleSigner,
    clock: Arc<dyn Clock>,
}

impl GovernedCapabilityAuthority {
    pub fn new(backend: RoleSigner, clock: Arc<dyn Clock>) -> Self {
        Self { backend, clock }
    }

    /// Issue a capability with an explicit aggregate limit over its own calls.
    /// Delegation-family limits use `issue_aggregate_family_root` instead.
    pub fn issue_capability_with_aggregate_budget(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        max_invocations: u32,
    ) -> Result<CapabilityToken, KernelError> {
        use chio_core::capability::aggregate_invocation::{
            AggregateInvocationBudget, AggregateInvocationScope,
        };

        ensure_capability_issuance_supported(&scope)?;
        let now = capability_authority_now_unix_secs(self.clock.as_ref())?;
        let body = CapabilityTokenBody {
            id: capability_id_at(now)?,
            issuer: self.authority_key_id()?,
            subject: subject.id(),
            scope,
            issued_at: now,
            expires_at: checked_capability_expiry(now, ttl_seconds)?,
            delegation_chain: vec![],
            aggregate_invocation_budget: Some(AggregateInvocationBudget {
                scope: AggregateInvocationScope::Capability,
                max_invocations,
                root_binding: None,
            }),
        };
        sign_capability(body, &self.backend)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }
}

impl CapabilityAuthority for GovernedCapabilityAuthority {
    /// An unreadable selector refuses issuance.
    fn authority_key_id(&self) -> Result<KeyId, KernelError> {
        ensure_schema_role(CHIO_CAPABILITY_SCHEMA, self.backend.role())
            .and_then(|()| self.backend.public_key())
            .map(|key| key.id())
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    fn issue_aggregate_family_root(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
        max_invocations: u32,
    ) -> Result<CapabilityToken, KernelError> {
        ensure_capability_issuance_supported(&scope)?;
        let now = capability_authority_now_unix_secs(self.clock.as_ref())?;
        let body = CapabilityTokenBody {
            id: capability_id_at(now)?,
            issuer: self.authority_key_id()?,
            subject: subject.id(),
            scope,
            issued_at: now,
            expires_at: checked_capability_expiry(now, ttl_seconds)?,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        CapabilityToken::sign_aggregate_family_root(body, max_invocations, &self.backend)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }

    /// Sign through the keyring Capability signer. The output key must be
    /// this authority's key.
    fn sign_capability_export(
        &self,
        schema_id: &str,
        canonical: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, KernelError> {
        let expected = self.authority_key_id()?;
        let outcome = sign_capability_export_with(&self.backend, schema_id, canonical)?;
        if outcome.public_key.id() != expected {
            return Err(KernelError::CapabilityIssuanceDenied(
                "export signer differs from the governed authority key".into(),
            ));
        }
        Ok(outcome)
    }

    fn issue_capability(
        &self,
        subject: &PublicKey,
        scope: ChioScope,
        ttl_seconds: u64,
    ) -> Result<CapabilityToken, KernelError> {
        ensure_capability_issuance_supported(&scope)?;
        let now = capability_authority_now_unix_secs(self.clock.as_ref())?;
        let body = CapabilityTokenBody {
            id: capability_id_at(now)?,
            issuer: self.authority_key_id()?,
            subject: subject.id(),
            scope,
            issued_at: now,
            expires_at: checked_capability_expiry(now, ttl_seconds)?,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        sign_capability(body, &self.backend)
            .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use chio_core::capability::{
        aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
        attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
        scope::{Constraint, MonetaryAmount, Operation, ToolGrant},
    };
    use chio_core::crypto::{sign_wrapped, KeySet, RoleKeyResolver, SigningMessage};

    fn capability_signer(key: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Capability, Arc::new(key.clone()))
    }

    pub(super) fn local_snapshot() -> Result<KernelAuthoritySnapshot, Box<dyn std::error::Error>> {
        let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([42; 32]))?;
        Ok(KernelAuthoritySnapshot::new(
            Arc::new(slots),
            &Default::default(),
            &KeySet::default(),
        )?)
    }

    fn tool_scope() -> ChioScope {
        ChioScope {
            grants: vec![ToolGrant {
                server_id: "server".to_string(),
                tool_name: "tool".to_string(),
                operations: vec![Operation::Invoke],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        }
    }

    fn signed_response(
        issuer: &Keypair,
        subject: &PublicKey,
        scope: ChioScope,
        issued_at: u64,
        expires_at: u64,
        aggregate_invocation_budget: Option<AggregateInvocationBudget>,
    ) -> Result<CapabilityToken, chio_core::error::Error> {
        CapabilityToken::sign(
            CapabilityTokenBody {
                id: "cap-issued-response".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.id(),
                scope,
                issued_at,
                expires_at,
                delegation_chain: vec![],
                aggregate_invocation_budget,
            },
            &capability_signer(issuer),
        )
    }

    // Local issuance refuses empty and reversed validity intervals before
    // signing. Re-sign one directly: the signature is genuine, so only the
    // signed-window check refuses it.
    fn resign_with_invalid_expiry(
        token: &mut CapabilityToken,
        expires_at: u64,
        issuer: &Keypair,
    ) -> chio_core::error::Result<()> {
        assert!(expires_at <= token.issued_at);
        token.expires_at = expires_at;
        token.signature = sign_wrapped(
            &capability_signer(issuer),
            CHIO_CAPABILITY_SCHEMA,
            &token.signing_body(),
        )?
        .0
        .signature;
        // Authentication succeeds, then the empty or reversed window refuses.
        assert!(matches!(
            token.verify_signature(&issuer.public_key()),
            Err(chio_core::error::Error::AttenuationViolation { reason })
                if reason == "capability issuance must precede expiry"
        ));
        Ok(())
    }

    fn session_and_workload(
        subject: &PublicKey,
    ) -> Result<
        (
            CapabilityIssuanceContext,
            CapabilityAuthorityWorkloadBinding,
        ),
        Box<dyn std::error::Error>,
    > {
        let issuance = CapabilityIssuanceContext::authoritative_session(
            TenantId::new("tenant-1")?,
            LineageId::new("lineage-1")?,
            SessionId::new("session-1")?,
            PrincipalId::new(subject.id().to_hex())?,
            IsolationEpochId::new("epoch-1")?,
            7,
        );
        let workload = CapabilityAuthorityWorkloadBinding {
            tenant_id: "tenant-1".to_string(),
            workload_id: "workload-1".to_string(),
            server_id: "authority-1".to_string(),
            signer_public_key: Keypair::generate().public_key(),
        };
        Ok((issuance, workload))
    }

    #[test]
    fn issuance_response_requires_the_exact_requested_security_binding(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let scope = tool_scope();
        let (issuance, workload) = session_and_workload(&subject.public_key())?;
        let binding = capability_security_binding(&issuance, &workload)?;
        let capability = CapabilityToken::sign_with_security_binding(
            CapabilityTokenBody {
                id: "cap-security-response".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: scope.clone(),
                issued_at: 100,
                expires_at: 160,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            binding.clone(),
            &capability_signer(&issuer),
        )?;

        validate_issued_capability_response_with_binding_at(
            &capability,
            &subject.public_key(),
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
            Some(&binding),
        )?;
        assert!(validate_issued_capability_response_at(
            &capability,
            &subject.public_key(),
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
        )
        .is_err());

        let mut wrong_binding = binding;
        wrong_binding.context_generation = 8;
        assert!(validate_issued_capability_response_with_binding_at(
            &capability,
            &subject.public_key(),
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
            Some(&wrong_binding),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn issuance_response_accepts_exact_trusted_direct_capability(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let capability = signed_response(&issuer, &subject, scope.clone(), 100, 160, None)?;

        validate_issued_capability_response_at(
            &capability,
            &subject,
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
        )?;
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_historical_issuer() -> Result<(), Box<dyn std::error::Error>> {
        let historical_issuer = Keypair::generate();
        let current_issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let mut capability =
            signed_response(&historical_issuer, &subject, scope.clone(), 100, 160, None)?;

        assert!(matches!(
            validate_issued_capability_response_at(
                &capability,
                &subject,
                &scope,
                60,
                &current_issuer.public_key(),
                100,
                30,
            ),
            Err(KernelError::UntrustedIssuer)
        ));
        // Substituting a trusted ID does not make a historical signature valid.
        capability.issuer = current_issuer.public_key().id();
        assert!(matches!(
            validate_issued_capability_response_at(
                &capability,
                &subject,
                &scope,
                60,
                &current_issuer.public_key(),
                100,
                30,
            ),
            Err(KernelError::InvalidSignature)
        ));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_far_future_issue_time() -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let capability = signed_response(&issuer, &subject, scope.clone(), 131, 132, None)?;

        let error = validate_issued_capability_response_at(
            &capability,
            &subject,
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
        )
        .expect_err("future issuance must fail closed");
        assert!(error.to_string().contains("too far in the future"));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_overlong_wall_clock_expiry(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let capability = signed_response(&issuer, &subject, scope.clone(), 130, 191, None)?;

        let error = validate_issued_capability_response_at(
            &capability,
            &subject,
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
        )
        .expect_err("wall-clock expiry beyond request allowance must fail closed");
        assert!(error.to_string().contains("wall-clock expiry"));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_already_expired_response() -> Result<(), Box<dyn std::error::Error>>
    {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let capability = signed_response(&issuer, &subject, scope.clone(), 40, 100, None)?;

        let error = match validate_issued_capability_response_at(
            &capability,
            &subject,
            &scope,
            60,
            &issuer.public_key(),
            100,
            30,
        ) {
            Ok(()) => panic!("expired issuance response must fail closed"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("already expired"));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_trusted_signed_subject_and_scope_substitutions(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let requested_subject = Keypair::generate().public_key();
        let substituted_subject = Keypair::generate().public_key();
        let requested_scope = ChioScope::default();
        let subject_substitution = signed_response(
            &issuer,
            &substituted_subject,
            requested_scope.clone(),
            100,
            160,
            None,
        )?;
        let scope_substitution =
            signed_response(&issuer, &requested_subject, tool_scope(), 100, 160, None)?;

        for (capability, reason) in [
            (
                &subject_substitution,
                "issued capability subject does not match the requested subject",
            ),
            (
                &scope_substitution,
                "issued capability scope does not match the requested scope",
            ),
        ] {
            assert!(matches!(
                validate_issued_capability_response(
                    capability,
                    &requested_subject,
                    &requested_scope,
                    60,
                    &issuer.public_key(),
                    chio_security_types::clock::UnixMillis::new(100_000),
                ),
                Err(KernelError::CapabilityIssuanceFailed(message)) if message == reason
            ));
        }
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_delegation_and_invalid_lifetimes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let mut scope = tool_scope();
        scope.grants[0].operations.push(Operation::Delegate);
        let delegator = Keypair::generate();
        let delegator_key = delegator.public_key();
        let link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: "cap-parent".to_string(),
                delegator: delegator_key.id(),
                delegatee: subject.id(),
                attenuations: Vec::new(),
                timestamp: 100,
                scope_hash: scope_hash(&scope)?,
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(delegator)),
        )?;
        let mut body = signed_response(&issuer, &subject, scope.clone(), 100, 160, None)?.body();
        body.delegation_chain = vec![link];
        let delegated = CapabilityToken::sign_with_keys(
            body,
            KeySet::from_untrusted_keys([delegator_key])?,
            &capability_signer(&issuer),
        )?;
        let widened = signed_response(&issuer, &subject, scope.clone(), 100, 161, None)?;
        let mut reversed = signed_response(&issuer, &subject, scope.clone(), 101, 160, None)?;
        resign_with_invalid_expiry(&mut reversed, 100, &issuer)?;

        for (capability, reason) in [
            (&delegated, "issued capability must be direct"),
            (
                &widened,
                "issued capability lifetime 61 exceeds requested TTL 60",
            ),
        ] {
            assert!(matches!(
                validate_issued_capability_response_at(
                    capability,
                    &subject,
                    &scope,
                    60,
                    &issuer.public_key(),
                    99,
                    30,
                ),
                Err(KernelError::CapabilityIssuanceFailed(message)) if message == reason
            ));
        }
        assert!(matches!(
            validate_issued_capability_response_at(
                &reversed,
                &subject,
                &scope,
                60,
                &issuer.public_key(),
                99,
                30,
            ),
            Err(KernelError::InvalidSignature)
        ));
        Ok(())
    }

    #[test]
    fn issuance_response_rejects_aggregate_and_accepts_cumulative_semantics(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let issuer = Keypair::generate();
        let subject = Keypair::generate().public_key();
        let aggregate_scope = tool_scope();
        let aggregate = signed_response(
            &issuer,
            &subject,
            aggregate_scope.clone(),
            100,
            160,
            Some(AggregateInvocationBudget {
                scope: AggregateInvocationScope::Capability,
                max_invocations: 2,
                root_binding: None,
            }),
        )?;
        assert!(matches!(
            validate_issued_capability_response(
                &aggregate,
                &subject,
                &aggregate_scope,
                60,
                &issuer.public_key(),
                chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
            ),
            Err(KernelError::CapabilityIssuanceDenied(_))
        ));

        let cumulative_scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "server".to_string(),
                tool_name: "tool".to_string(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![Constraint::RequireCumulativeApprovalAbove {
                    threshold: MonetaryAmount {
                        units: 100,
                        currency: "USD".to_string(),
                    },
                    approval_budget_id: "budget-1".to_string(),
                    approval_budget_epoch: 1,
                    cumulative_approval_root_binding: None,
                }],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };
        let requested_cumulative_scope = cumulative_scope.clone();
        let cumulative = CapabilityToken::sign_cumulative_approval_family_root(
            CapabilityTokenBody {
                id: "cap-cumulative-response".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.id(),
                scope: cumulative_scope,
                issued_at: 100,
                expires_at: 160,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &capability_signer(&issuer),
        )?;
        validate_issued_capability_response_at(
            &cumulative,
            &subject,
            &requested_cumulative_scope,
            60,
            &issuer.public_key(),
            100,
            0,
        )?;
        Ok(())
    }

    #[test]
    fn local_authority_issues_cumulative_approval_capabilities(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = local_snapshot()?;
        let authority = LocalCapabilityAuthority::new(&snapshot);
        let subject = Keypair::generate().public_key();
        let mut scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "server".to_string(),
                tool_name: "tool".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::RequireCumulativeApprovalAbove {
                    threshold: MonetaryAmount {
                        units: 100,
                        currency: "USD".to_string(),
                    },
                    approval_budget_id: "budget-1".to_string(),
                    approval_budget_epoch: 1,
                    cumulative_approval_root_binding: None,
                }],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        };

        let capability = authority.issue_capability(&subject, scope.clone(), 300)?;
        assert!(capability.scope.has_cumulative_approval());
        assert!(capability.scope.grants[0]
            .constraints
            .iter()
            .any(|constraint| {
                matches!(
                    constraint,
                    Constraint::RequireCumulativeApprovalAbove {
                        cumulative_approval_root_binding: None,
                        ..
                    }
                )
            }));

        scope.grants[0].operations.push(Operation::Delegate);
        let family = authority.issue_capability(&subject, scope.clone(), 300)?;
        let pin = snapshot
            .resolve(AuthorityRole::Capability, &authority.authority_key_id()?)
            .ok_or("missing Capability pin")?;
        assert!(family.scope.grants[0]
            .constraints
            .iter()
            .any(|constraint| matches!(
                constraint,
                Constraint::RequireCumulativeApprovalAbove {
                    cumulative_approval_root_binding: Some(_),
                    ..
                }
            )));
        validate_issued_capability_response_at(
            &family,
            &subject,
            &scope,
            300,
            &pin,
            family.issued_at,
            0,
        )?;
        Ok(())
    }

    struct FixedClock(Result<u64, ClockError>);

    impl chio_security_types::clock::Clock for FixedClock {
        fn read(
            &self,
        ) -> core::result::Result<
            chio_security_types::clock::ClockReading,
            chio_security_types::clock::ClockError,
        > {
            let value: Result<u64, ClockError> = self.0;
            let value = value.map_err(|_| chio_security_types::clock::ClockError::Unavailable)?;
            chio_security_types::clock::Clock::read(
                &chio_security_types::clock::FixedClock::from_millis(value),
            )
        }
    }

    #[test]
    fn local_authority_fails_closed_when_clock_is_unavailable(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = local_snapshot()?;
        let authority = LocalCapabilityAuthority::new_with_clock(
            &snapshot,
            Arc::new(FixedClock(Err(ClockError::Unavailable))),
        );
        assert!(matches!(
            authority.issue_capability(
                &Keypair::generate().public_key(),
                ChioScope::default(),
                60,
            ),
            Err(KernelError::CapabilityIssuanceFailed(message))
                if message.contains("clock is unavailable")
        ));
        Ok(())
    }

    #[test]
    fn local_issuance_stays_with_the_selected_capability_slot_across_rotation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let first = local_snapshot()?;
        let clock = Arc::new(FixedClock(Ok(1_700_000_000_000)));
        let held = LocalCapabilityAuthority::new_with_clock(&first, clock.clone());
        let first_id = held.authority_key_id()?;
        let first_pin = first
            .resolve(AuthorityRole::Capability, &first_id)
            .ok_or("missing initial Capability pin")?;
        let slots = KernelAuthorities::derive_local(&LocalRootSeed::new([43; 32]))?;
        let second = first.next(
            Arc::new(slots),
            &Default::default(),
            &KeySet::from_untrusted_keys([first_pin.clone()])?,
        )?;
        let current = LocalCapabilityAuthority::new_with_clock(&second, clock);
        let current_id = current.authority_key_id()?;
        let current_pin = second
            .resolve(AuthorityRole::Capability, &current_id)
            .ok_or("missing replacement Capability pin")?;
        assert_ne!(first_id, current_id);
        assert_eq!(held.trusted_key_ids(), vec![first_id]);
        assert_eq!(current.trusted_key_ids(), vec![current_id]);
        assert_eq!(
            second
                .resolve(AuthorityRole::Capability, &first_id)
                .as_ref(),
            Some(&first_pin)
        );
        assert!(second
            .resolve(AuthorityRole::Receipt, &current_id)
            .is_none());

        let subject = Keypair::generate().public_key();
        let scope = tool_scope();
        let old = held.issue_capability(&subject, scope.clone(), 60)?;
        let new = current.issue_capability(&subject, scope.clone(), 60)?;
        for (token, pin) in [(&old, &first_pin), (&new, &current_pin)] {
            assert_eq!(token.issuer, pin.id());
            assert_eq!(token.subject, subject.id());
            assert!(token.verify_signature(pin)?);
            validate_issued_capability_response_at(
                token,
                &subject,
                &scope,
                60,
                pin,
                1_700_000_000,
                0,
            )?;
        }
        assert!(matches!(
            validate_issued_capability_response_at(
                &old,
                &subject,
                &scope,
                60,
                &current_pin,
                1_700_000_000,
                0
            ),
            Err(KernelError::UntrustedIssuer)
        ));
        let mut family_scope = scope;
        family_scope.grants[0].operations.push(Operation::Delegate);
        let root = held.issue_aggregate_family_root(&subject, family_scope.clone(), 60, 3)?;
        validate_issued_aggregate_family_root_response(
            &root,
            &subject,
            &family_scope,
            60,
            &first_pin,
            3,
            chio_security_types::clock::UnixMillis::new(1_700_000_000_000),
        )?;
        Ok(())
    }

    #[test]
    fn governed_authority_signs_through_the_supplied_backend() {
        let keypair = Keypair::generate();
        let public_key = keypair.public_key();
        let backend = RoleSigner::new(AuthorityRole::Capability, Arc::new(keypair));
        let authority =
            GovernedCapabilityAuthority::new(backend, Arc::new(FixedClock(Ok(1_700_000_000_000))));
        let capability = match authority.issue_capability(
            &Keypair::generate().public_key(),
            ChioScope::default(),
            60,
        ) {
            Ok(capability) => capability,
            Err(error) => panic!("governed capability failed: {error}"),
        };

        assert_eq!(capability.issuer, public_key.id());
        assert_eq!(capability.issued_at, 1_700_000_000);
        assert!(matches!(capability.verify_signature(&public_key), Ok(true)));
    }

    /// A rotating backend whose current selector cannot be read.
    pub(crate) struct UnreadableSelectorBackend(pub(crate) chio_core::crypto::Keypair);

    impl Signer for UnreadableSelectorBackend {
        fn public_key(&self) -> chio_core::error::Result<PublicKey> {
            Err(chio_core::Error::InvalidPublicKey(
                "selector unavailable".to_string(),
            ))
        }

        fn sign(
            &self,
            message: SigningMessage<'_>,
        ) -> chio_core::error::Result<chio_core::crypto::SigningOutcome> {
            self.0.sign(message)
        }
    }

    #[test]
    fn governed_authority_without_a_current_key_trusts_nothing_and_refuses_issuance() {
        let authority = GovernedCapabilityAuthority::new(
            RoleSigner::new(
                AuthorityRole::Capability,
                Arc::new(UnreadableSelectorBackend(Keypair::generate())),
            ),
            Arc::new(FixedClock(Ok(1_700_000_000_000))),
        );
        let subject = Keypair::generate().public_key();
        let refused = |result: Result<CapabilityToken, KernelError>| {
            matches!(
                result,
                Err(KernelError::CapabilityIssuanceFailed(message))
                    if message == "invalid public key: selector unavailable"
            )
        };

        assert!(authority.trusted_key_ids().is_empty());
        assert!(matches!(
            authority.authority_key_id(),
            Err(KernelError::CapabilityIssuanceFailed(message))
                if message == "invalid public key: selector unavailable"
        ));
        assert!(refused(authority.issue_capability(
            &subject,
            ChioScope::default(),
            60
        )));
        assert!(refused(authority.issue_capability_with_aggregate_budget(
            &subject,
            ChioScope::default(),
            60,
            1,
        )));
        assert!(refused(authority.issue_aggregate_family_root(
            &subject,
            ChioScope::default(),
            60,
            1,
        )));
    }

    #[test]
    fn governed_authority_refuses_another_role_before_reading_its_selector() {
        let authority = GovernedCapabilityAuthority::new(
            RoleSigner::new(
                AuthorityRole::Receipt,
                Arc::new(UnreadableSelectorBackend(Keypair::generate())),
            ),
            Arc::new(FixedClock(Ok(1_700_000_000_000))),
        );
        let refusal = chio_core::Error::RoleRefusedSchema {
            role: AuthorityRole::Receipt,
        }
        .to_string();
        assert!(authority.trusted_key_ids().is_empty());
        assert!(matches!(
            authority.authority_key_id(),
            Err(KernelError::CapabilityIssuanceFailed(message)) if message == refusal
        ));
        let subject = Keypair::generate().public_key();
        for result in [
            authority.issue_capability(&subject, ChioScope::default(), 60),
            authority.issue_capability_with_aggregate_budget(&subject, ChioScope::default(), 60, 1),
            authority.issue_aggregate_family_root(&subject, ChioScope::default(), 60, 1),
        ] {
            assert!(matches!(
                result,
                Err(KernelError::CapabilityIssuanceFailed(message)) if message == refusal
            ));
        }
    }

    mod contextual_issuance {
        use super::*;
        use chio_core::capability::runtime_attestation::RuntimeAssuranceTier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingSigner {
            key: Keypair,
            signatures: AtomicUsize,
        }

        impl Signer for CountingSigner {
            fn public_key(&self) -> chio_core::error::Result<PublicKey> {
                Ok(self.key.public_key())
            }

            fn sign(
                &self,
                message: SigningMessage<'_>,
            ) -> chio_core::error::Result<chio_core::crypto::SigningOutcome> {
                self.signatures.fetch_add(1, Ordering::SeqCst);
                self.key.sign(message)
            }
        }

        fn counted_authority() -> (Arc<CountingSigner>, GovernedCapabilityAuthority) {
            let counter = Arc::new(CountingSigner {
                key: Keypair::generate(),
                signatures: AtomicUsize::new(0),
            });
            let backend = RoleSigner::new(AuthorityRole::Capability, counter.clone());
            let authority =
                GovernedCapabilityAuthority::new(backend, Arc::new(FixedClock(Ok(100_000))));
            (counter, authority)
        }

        fn attestation() -> RuntimeAttestationEvidence {
            RuntimeAttestationEvidence {
                schema: "test.runtime.v1".into(),
                verifier: "test-verifier".into(),
                tier: RuntimeAssuranceTier::Basic,
                issued_at: 90,
                expires_at: 160,
                evidence_sha256: "a".repeat(64),
                runtime_identity: None,
                workload_identity: None,
                claims: None,
            }
        }

        /// A signer capable of plain issuance that declares a workload
        /// but has no implementation to sign its security binding.
        struct ConfiguredIssuer<'a> {
            inner: &'a GovernedCapabilityAuthority,
            workload: &'a CapabilityAuthorityWorkloadBinding,
        }

        impl CapabilityAuthority for ConfiguredIssuer<'_> {
            fn authority_key_id(&self) -> Result<KeyId, KernelError> {
                self.inner.authority_key_id()
            }

            fn workload_binding(&self) -> Option<CapabilityAuthorityWorkloadBinding> {
                Some(self.workload.clone())
            }

            fn issue_capability(
                &self,
                subject: &PublicKey,
                scope: ChioScope,
                ttl_seconds: u64,
            ) -> Result<CapabilityToken, KernelError> {
                self.inner.issue_capability(subject, scope, ttl_seconds)
            }
        }

        #[test]
        fn default_contextual_issuance_refuses_before_signing_with_or_without_attestation(
        ) -> Result<(), Box<dyn std::error::Error>> {
            let (counter, plain) = counted_authority();
            let subject = Keypair::generate().public_key();
            let (session, workload) = session_and_workload(&subject)?;
            let configured = ConfiguredIssuer {
                inner: &plain,
                workload: &workload,
            };
            let authorities: [&dyn CapabilityAuthority; 2] = [&plain, &configured];
            for authority in authorities {
                for evidence in [None, Some(attestation())] {
                    assert!(matches!(
                        authority.issue_capability_with_security_context(
                            &subject, tool_scope(), 60, evidence, &session,
                        ),
                        Err(KernelError::CapabilityIssuanceDenied(reason))
                            if reason == "this authority does not support issuance with a security context"
                    ));
                }
            }
            assert_eq!(counter.signatures.load(Ordering::SeqCst), 0);
            Ok(())
        }

        #[test]
        fn default_attestation_issuance_accepts_only_unbound_requests_without_evidence(
        ) -> Result<(), Box<dyn std::error::Error>> {
            let (counter, plain) = counted_authority();
            let subject = Keypair::generate().public_key();
            let (_, workload) = session_and_workload(&subject)?;
            let configured = ConfiguredIssuer {
                inner: &plain,
                workload: &workload,
            };
            let authorities: [&dyn CapabilityAuthority; 2] = [&plain, &configured];
            for authority in authorities {
                assert!(matches!(
                    authority.issue_capability_with_attestation(
                        &subject, tool_scope(), 60, Some(attestation()),
                    ),
                    Err(KernelError::CapabilityIssuanceDenied(reason))
                        if reason == "this authority does not support runtime attestation"
                ));
            }
            assert!(matches!(
                configured.issue_capability_with_attestation(&subject, tool_scope(), 60, None),
                Err(KernelError::CapabilityIssuanceDenied(reason))
                    if reason == "workload-bound capability issuance requires a security context"
            ));
            assert_eq!(counter.signatures.load(Ordering::SeqCst), 0);
            let token =
                plain.issue_capability_with_attestation(&subject, tool_scope(), 60, None)?;
            assert_eq!(counter.signatures.load(Ordering::SeqCst), 1);
            assert!(token.verify_signature(&counter.key.public_key())?);
            assert_eq!(token.subject, subject.id());
            assert_eq!(token.security_binding()?, None);
            Ok(())
        }

        /// The independent session is pinned before receiving the request.
        struct SessionIssuer<'a> {
            issuer: ConfiguredIssuer<'a>,
            session: &'a CapabilityIssuanceContext,
        }

        impl CapabilityAuthority for SessionIssuer<'_> {
            fn authority_key_id(&self) -> Result<KeyId, KernelError> {
                self.issuer.authority_key_id()
            }

            fn workload_binding(&self) -> Option<CapabilityAuthorityWorkloadBinding> {
                self.issuer.workload_binding()
            }

            fn issue_capability(
                &self,
                _subject: &PublicKey,
                _scope: ChioScope,
                _ttl_seconds: u64,
            ) -> Result<CapabilityToken, KernelError> {
                Err(KernelError::CapabilityIssuanceDenied(
                    "session required".into(),
                ))
            }

            fn issue_capability_with_security_context(
                &self,
                subject: &PublicKey,
                scope: ChioScope,
                ttl_seconds: u64,
                runtime_attestation: Option<RuntimeAttestationEvidence>,
                context: &CapabilityIssuanceContext,
            ) -> Result<CapabilityToken, KernelError> {
                if context != self.session || runtime_attestation.is_some() {
                    return Err(KernelError::CapabilityIssuanceDenied(
                        "unsupported session request".into(),
                    ));
                }
                let binding = capability_security_binding(context, self.issuer.workload)?;
                if binding.principal_id != subject.id().to_hex() || binding.context_generation == 0
                {
                    return Err(KernelError::CapabilityIssuanceDenied(
                        "invalid session principal or generation".into(),
                    ));
                }
                let now = capability_authority_now_unix_secs(self.issuer.inner.clock.as_ref())?;
                CapabilityToken::sign_with_security_binding(
                    CapabilityTokenBody {
                        id: "cap-explicit-session".into(),
                        issuer: self.authority_key_id()?,
                        subject: subject.id(),
                        scope,
                        issued_at: now,
                        expires_at: checked_capability_expiry(now, ttl_seconds)?,
                        delegation_chain: Vec::new(),
                        aggregate_invocation_budget: None,
                    },
                    binding,
                    &self.issuer.inner.backend,
                )
                .map_err(|error| KernelError::CapabilityIssuanceFailed(error.to_string()))
            }
        }

        #[test]
        fn explicit_contextual_issuer_signs_only_the_admitted_session_and_workload(
        ) -> Result<(), Box<dyn std::error::Error>> {
            let (counter, plain) = counted_authority();
            let subject = Keypair::generate().public_key();
            let (session, workload) = session_and_workload(&subject)?;
            let pinned = SessionIssuer {
                issuer: ConfiguredIssuer {
                    inner: &plain,
                    workload: &workload,
                },
                session: &session,
            };
            let authority: &dyn CapabilityAuthority = &pinned;
            let mut changed = session.clone();
            changed.context_generation = Some(8);
            let incomplete = CapabilityIssuanceContext::tenant_lineage(
                session.tenant_id.clone(),
                session.lineage_id.clone(),
            );
            for (context, evidence) in [
                (&changed, None),
                (&incomplete, None),
                (&session, Some(attestation())),
            ] {
                assert!(matches!(
                    authority.issue_capability_with_security_context(
                        &subject,
                        tool_scope(),
                        60,
                        evidence,
                        context,
                    ),
                    Err(KernelError::CapabilityIssuanceDenied(_))
                ));
            }
            let mut foreign = workload.clone();
            foreign.tenant_id = "tenant-2".into();
            let crossed = SessionIssuer {
                issuer: ConfiguredIssuer {
                    inner: &plain,
                    workload: &foreign,
                },
                session: &session,
            };
            assert!(matches!(
                crossed.issue_capability_with_security_context(
                    &subject, tool_scope(), 60, None, &session,
                ),
                Err(KernelError::CapabilityIssuanceDenied(reason))
                    if reason == "security-bound capability tenant does not match the authority workload"
            ));
            assert_eq!(counter.signatures.load(Ordering::SeqCst), 0);
            let expected = capability_security_binding(&session, &workload)?;
            let scope = tool_scope();
            let token = authority.issue_capability_with_security_context(
                &subject,
                scope.clone(),
                60,
                None,
                &session,
            )?;
            assert_eq!(counter.signatures.load(Ordering::SeqCst), 1);
            let validate = |binding: &CapabilitySecurityBinding| {
                validate_issued_capability_response_with_binding_at(
                    &token,
                    &subject,
                    &scope,
                    60,
                    &counter.key.public_key(),
                    100,
                    0,
                    Some(binding),
                )
            };
            validate(&expected)?;
            assert_eq!(token.security_binding()?.as_ref(), Some(&expected));
            let mut other_workload = expected;
            other_workload.workload_id = "workload-2".into();
            assert!(matches!(
                validate(&other_workload),
                Err(KernelError::CapabilityIssuanceFailed(reason))
                    if reason == "issued capability security binding does not match the requested binding"
            ));
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityStatus {
    pub issuer_state: AuthoritySnapshot,
    pub public_key: PublicKey,
    pub generation: u64,
    pub rotated_at: u64,
    pub trusted_public_keys: Vec<PublicKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityTrustedKeySnapshot {
    pub key_id: KeyId,
    pub generation: u64,
    pub activated_at: u64,
    pub lifecycle: lifecycle::AuthorityKeyLifecycle,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthoritySnapshot {
    pub key_id: KeyId,
    pub generation: u64,
    pub rotated_at: u64,
    pub trusted_keys: Vec<AuthorityTrustedKeySnapshot>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorityStoreError {
    #[error(transparent)]
    SignedJson(#[from] chio_core::canonical::UntrustedJsonError),
    #[error(transparent)]
    Clock(#[from] chio_security_types::clock::ClockError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("failed to prepare authority store directory: {0}")]
    Io(#[from] std::io::Error),

    #[error("authority core operation failed")]
    Core(#[from] chio_core::error::Error),

    #[error("authority fence rejected mutation: {0}")]
    Fence(String),

    #[error(transparent)]
    Schema(#[from] chio_security_types::schema::SchemaRefusal),

    #[error("authority head is absent from persisted issuer history; restore an authenticated backup before reopening")]
    MissingIssuerHistory,

    #[error("authority identity is missing")]
    MissingIdentity,

    #[error("authority cluster fence is missing")]
    MissingClusterFence,

    #[error("authority storage uses journal mode `{found}`; readers require WAL")]
    UnsupportedJournalMode { found: String },
}
