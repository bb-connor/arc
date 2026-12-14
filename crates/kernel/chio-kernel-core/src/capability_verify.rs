//! Pure capability verification.
//!
//! Given a `CapabilityToken`, a [`RoleKeyResolver`], and a clock, this
//! module answers: "is the issuer a trusted `Capability` key, does the
//! signature verify under that resolved key, and is the capability inside
//! its validity window right now?". The issuer's key is always the one the
//! resolver returns for the `Capability` role, never the key the token
//! carries. It does NOT check:
//!
//! - Revocation (stateful, lives in `chio-kernel::revocation_runtime`).
//! - Delegation-chain lineage against the receipt store (IO-dependent).
//! - Scope match against a request (use [`crate::scope::resolve_capability_grants`]).
//! - DPoP subject binding (lives in `chio-kernel::dpop`).
//!
//! All four are orchestrated by `chio-kernel::ChioKernel::evaluate_tool_call`,
//! which calls into this module for the pure pieces and its own async/std
//! plumbing for the rest.
//!
//! Verified-core boundary note:
//! `formal/proof-manifest.toml` includes this module in the bounded verified
//! core because it performs only issuer-trust, signature, and time-window
//! checks over an in-memory capability token. Revocation stores, delegation
//! lineage joins, and transport-bound subject proof remain excluded surfaces.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};

use chio_core_types::capability::{
    aggregate_invocation::verify_aggregate_invocation_budget,
    attenuation::{validate_delegation_chain, ScopeHash},
    caveat::CapabilitySecurityBinding,
    cumulative_approval::verify_cumulative_approval_constraints,
    features::{CapabilityNegotiation, AGGREGATE_INVOCATION_BUDGET, CUMULATIVE_APPROVAL_BUDGET},
    scope::ChioScope,
    token::{CapabilityToken, CHIO_CAPABILITY_SCHEMA},
};
use chio_core_types::crypto::{
    ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleKeyResolver,
};
use chio_core_types::error::Error as CoreError;

use crate::budget_split::{BudgetRegistry, BudgetSplitError, NoopBudgetRegistry};
use crate::clock::Clock;
use crate::formal_core::{classify_time_window, TimeWindowStatus};
use crate::normalized::{NormalizationError, NormalizedVerifiedCapability};

/// The subset of a verified capability that portable callers actually need.
///
/// This deliberately excludes mutable kernel state (budget counters,
/// revocation membership) and avoids returning a reference into the token
/// so adapters that drop the token after verification can still act on
/// the captured scope.
/// Only the owning verifier can construct this result. Projections may expose
/// its values, but cannot be converted back into verification evidence.
///
/// ```compile_fail
/// use chio_kernel_core::VerifiedCapability;
/// fn forge(bytes: &[u8]) {
///     let _ = serde_json::from_slice::<VerifiedCapability>(bytes);
/// }
/// ```
///
/// Every token value that evaluation reads after verification (the
/// security binding, the optional-family flags and the delegated budget
/// request) is copied here from the same token value whose signature was
/// verified, so no post-verification step reads the token again.
#[derive(Debug, Clone)]
pub struct VerifiedCapability {
    /// The capability ID.
    id: String,
    /// The subject's key id.
    subject: KeyId,
    /// The issuer's key id: the id under which the `Capability` role key
    /// that verified the signature was resolved.
    issuer: KeyId,
    /// The authorized scope.
    scope: ChioScope,
    /// `issued_at` timestamp (Unix seconds).
    issued_at: u64,
    /// `expires_at` timestamp (Unix seconds).
    expires_at: u64,
    /// The clock value used for time-bound enforcement.
    evaluated_at: u64,
    /// The sibling-sum admission the verified token requests, when it is
    /// delegated.
    delegated_budget: Option<DelegatedBudget>,
    /// Signed link count, retained for receipt attribution.
    delegation_depth: usize,
    /// The security-context binding state of the verified token.
    security_binding: SecurityBindingState,
    /// Set only after checking the negotiated lineage against the issuer's
    /// independent scope pin. A local verification cannot set this.
    verified_body: Option<chio_core_types::Hash>,
    /// The verified token carries an aggregate invocation budget.
    aggregate_budget: bool,
    /// The verified token's scope carries a cumulative approval budget.
    cumulative_approval: bool,
}

/// The sibling-sum admission a delegated token requests from its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DelegatedBudget {
    /// Capability id of the immediate parent (the last delegation link).
    pub(crate) parent_capability_id: String,
    /// Requested share in basis points; a missing field requests the full
    /// parent share.
    pub(crate) requested_share_bps: u16,
}

/// Security-context binding carried by the verified token's caveats.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum SecurityBindingState {
    /// No caveat binds a security context.
    Absent,
    /// Exactly one caveat binds a security context.
    Bound(Box<CapabilitySecurityBinding>),
    /// The caveats do not decode to at most one binding; the reason is kept
    /// for the deny text.
    Invalid(String),
}

// Diagnostics must not expose the signed session, principal or workload.
impl core::fmt::Debug for SecurityBindingState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Absent => "Absent",
            Self::Bound(_) => "Bound",
            Self::Invalid(_) => "Invalid",
        })
    }
}

impl VerifiedCapability {
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The subject's key id.
    #[must_use]
    pub fn subject(&self) -> KeyId {
        self.subject
    }
    /// The issuer's key id.
    #[must_use]
    pub fn issuer(&self) -> KeyId {
        self.issuer
    }
    #[must_use]
    pub fn scope(&self) -> &ChioScope {
        &self.scope
    }
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    #[must_use]
    pub fn evaluated_at(&self) -> u64 {
        self.evaluated_at
    }
    pub(crate) fn delegated_budget(&self) -> Option<&DelegatedBudget> {
        self.delegated_budget.as_ref()
    }
    pub(crate) fn has_full_verification(&self) -> bool {
        self.verified_body.is_some()
    }

    /// Compare two independently verified copies of the same signed input
    /// across native admission and dispatch. Excludes the issuer's outer
    /// signature and the evaluation clock. Two local checks are insufficient.
    #[must_use]
    pub fn same_verified_body(&self, other: &Self) -> bool {
        self.verified_body.is_some() && self.verified_body == other.verified_body
    }

    /// Corroborate a retained token's signing body against the original full
    /// admission. Local verification alone cannot establish this binding.
    ///
    /// This comparison excludes the outer signature. The caller must verify
    /// that signature separately when authenticating a presented token. A match
    /// neither authorizes fresh use nor establishes current validity.
    #[must_use]
    pub fn matches_verified_token_body(&self, token: &CapabilityToken) -> bool {
        let Some(expected) = self.verified_body.as_ref() else {
            return false;
        };
        signing_body_hash(token).is_ok_and(|actual| &actual == expected)
    }

    pub(crate) fn delegation_depth(&self) -> usize {
        self.delegation_depth
    }
    pub(crate) fn security_binding(&self) -> &SecurityBindingState {
        &self.security_binding
    }
    pub(crate) fn uses_aggregate_budget(&self) -> bool {
        self.aggregate_budget
    }
    pub(crate) fn uses_cumulative_approval(&self) -> bool {
        self.cumulative_approval
    }
}

#[cfg(test)]
impl VerifiedCapability {
    pub(crate) fn set_security_binding_for_test(&mut self, state: SecurityBindingState) {
        self.security_binding = state;
    }
}

impl VerifiedCapability {
    /// Project this verification result into the proof-facing normalized AST.
    pub fn normalized(&self) -> Result<NormalizedVerifiedCapability, NormalizationError> {
        NormalizedVerifiedCapability::try_from(self)
    }
}

/// Errors raised by [`verify_capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
    /// No `Capability` role key is enrolled under the issuer's key id.
    UntrustedIssuer,
    /// The signature did not verify under the resolved issuer key.
    InvalidSignature,
    /// Token is not yet valid (clock is more than `NOT_BEFORE_SKEW_SECS`
    /// before `issued_at`).
    NotYetValid,
    /// Token has expired.
    Expired,
    /// Attenuated capability token violated the chain-binding rule.
    /// `attenuation_proof.parent_scope_hash` did not match either the
    /// issuer's trust-root scope hash (direct issue) or the last
    /// delegation link's `scope_hash` (delegated chain).
    AttenuationViolation(String),
    /// Sibling-sum budget enforcement rejected this delegation.
    BudgetSplitRejected(BudgetSplitError),
    /// An internal invariant was violated (e.g. canonical-JSON failure).
    Internal(String),
}

impl From<BudgetSplitError> for CapabilityError {
    fn from(err: BudgetSplitError) -> Self {
        CapabilityError::BudgetSplitRejected(err)
    }
}

/// Verify the signature, issuer trust, and time-bounds of a capability token.
///
/// Ordinary delegation also checks the signed links and grant coverage.
/// Independent scope pins and signed ancestry are checked by the full
/// verifier. Revocation lookup and subject binding remain caller duties.
///
/// This wrapper uses a [`NoopBudgetRegistry`] internally; callers that need
/// sibling-sum budget enforcement must use [`verify_capability_with_budgets`]
/// directly with their own [`BudgetRegistry`] instance.
pub fn verify_capability(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
) -> Result<VerifiedCapability, CapabilityError> {
    let mut budgets = NoopBudgetRegistry;
    verify_capability_with_budgets(token, keys, clock, &mut budgets)
}

/// Verify a capability token while enforcing the sibling-sum budget split.
///
/// The default [`verify_capability`] wrapper uses a [`NoopBudgetRegistry`].
///
/// Sibling-sum enforcement: when the token carries a non-empty
/// `delegation_chain`, the verifier asks `budgets` to admit the new child
/// under the immediate parent (the last entry in the chain). The proposed
/// share is `token.budget_share_bps.unwrap_or(MAX_BUDGET_SHARE_BPS)`: a
/// missing field is interpreted as a request for the full parent share.
/// The parent itself must already be registered in `budgets` from
/// verifier-owned lineage or a parent snapshot. Unknown parents fail closed.
/// Per-token validation has already enforced the `<= 10_000` cap by the time
/// the token reaches this function.
pub fn verify_capability_with_budgets(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    budgets: &mut dyn BudgetRegistry,
) -> Result<VerifiedCapability, CapabilityError> {
    let BaseVerification { verified, .. } =
        verify_capability_base(token, keys, clock, false, false)?;
    verify_local_delegation(token)?;
    admit_delegated_budget(&verified, budgets)?;
    Ok(verified)
}

/// A token whose issuer resolved to a `Capability` role key and whose
/// signature verified under that key, with the key that verified it.
struct BaseVerification {
    verified: VerifiedCapability,
    /// The resolved `Capability` key. Optional-family root checks receive
    /// only this key, never the caller's whole trust set.
    issuer_key: PublicKey,
}

/// Resolve the token issuer's key under the `Capability` role. A resolver
/// miss, or a resolver that answers with a key enrolled under another id, is
/// [`CapabilityError::UntrustedIssuer`].
fn resolve_issuer(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
) -> Result<PublicKey, CapabilityError> {
    let issuer_id = token.issuer;
    keys.resolve(AuthorityRole::Capability, &issuer_id)
        .filter(|key| key.id() == issuer_id)
        .ok_or(CapabilityError::UntrustedIssuer)
}

/// Verify the token's signature under `resolved`, the `Capability` key the
/// resolver returned, never under the key the token carries.
fn verify_under_resolved_issuer(
    token: &CapabilityToken,
    resolved: &PublicKey,
) -> Result<(), CapabilityError> {
    // The schema-to-role pair is a constant of this verifier, so where it is
    // checked changes no verdict; checking it after the resolver miss keeps
    // the untrusted-issuer refusal free of the role-table scan.
    ensure_schema_role(CHIO_CAPABILITY_SCHEMA, AuthorityRole::Capability)
        .map_err(|error| CapabilityError::Internal(error.to_string()))?;
    match token.verify_signature(resolved) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CapabilityError::InvalidSignature),
        Err(error) => Err(map_optional_feature_error(error)),
    }
}

fn verify_capability_base(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    aggregate_budget_enabled: bool,
    cumulative_approval_enabled: bool,
) -> Result<BaseVerification, CapabilityError> {
    // Resolve only the Capability role, before checking negotiated features.
    let issuer_key = resolve_issuer(token, keys)?;
    if !aggregate_budget_enabled && token_uses_aggregate_budget(token) {
        return Err(CapabilityError::AttenuationViolation(
            "aggregate_invocation_budget was not negotiated".to_string(),
        ));
    }
    if !cumulative_approval_enabled && token_uses_cumulative_approval(token) {
        return Err(CapabilityError::AttenuationViolation(
            "cumulative_approval_budget was not negotiated".to_string(),
        ));
    }

    // Signature check under the resolved key.
    verify_under_resolved_issuer(token, &issuer_key)?;

    // Time-bound check.
    let now = clock
        .unix_millis()
        .map_err(|error| CapabilityError::Internal(error.to_string()))?
        .as_secs();
    match classify_time_window(now, token.issued_at, token.expires_at) {
        TimeWindowStatus::Valid => {}
        TimeWindowStatus::NotYetValid => return Err(CapabilityError::NotYetValid),
        TimeWindowStatus::Expired => return Err(CapabilityError::Expired),
    }

    let security_binding = match token.security_binding() {
        Ok(None) => SecurityBindingState::Absent,
        Ok(Some(binding)) => SecurityBindingState::Bound(Box::new(binding)),
        Err(error) => SecurityBindingState::Invalid(error.to_string()),
    };
    let delegated_budget = token
        .delegation_chain
        .last()
        .map(|parent_link| DelegatedBudget {
            parent_capability_id: parent_link.capability_id.clone(),
            requested_share_bps: token
                .budget_share_bps
                .unwrap_or(crate::budget_split::MAX_BUDGET_SHARE_BPS),
        });

    Ok(BaseVerification {
        verified: VerifiedCapability {
            id: token.id.clone(),
            subject: token.subject,
            issuer: issuer_key.id(),
            scope: token.scope.clone(),
            issued_at: token.issued_at,
            expires_at: token.expires_at,
            evaluated_at: now,
            delegated_budget,
            delegation_depth: token.delegation_chain.len(),
            security_binding,
            verified_body: None,
            aggregate_budget: token.aggregate_invocation_budget.is_some(),
            cumulative_approval: token.scope.has_cumulative_approval(),
        },
        issuer_key,
    })
}

/// Admit the verified token's delegated budget request. Takes the verified
/// value, so admission reads exactly what the signature covered.
pub(crate) fn admit_delegated_budget(
    verified: &VerifiedCapability,
    budgets: &mut dyn BudgetRegistry,
) -> Result<(), CapabilityError> {
    // Sibling-sum budget split. Only fires for tokens that carry a
    // delegation chain; root-issued tokens have nothing to split.
    //
    // The parent must already be registered from verifier-owned lineage
    // or a parent snapshot. Unknown parents fail closed; the verifier must
    // not fabricate a missing parent share at MAX_BUDGET_SHARE_BPS.
    //
    // This runs on the shared VERIFY surface (portable/preflight verdicts and
    // adapter one-shot evaluations produced by the pure `evaluate_*` entry
    // points). None of those callers hold a `PostAdmissionDropGuard` or reach
    // `release_admitted_capability_budget`, so this MUST NOT take a holder
    // lease: a lease acquired here would never be released and would pin the
    // child edge upward forever. `verify_child_admission` runs the same
    // fail-closed oversubscription checks and still commits a fresh child's
    // share for sibling-sum accounting, but records no releasable holder. The
    // authoritative lease is taken separately by the hosted dispatch path
    // (`ChioKernel::admit_capability_budget`), which owns the matching release.
    if let Some(request) = verified.delegated_budget() {
        budgets.verify_child_admission(
            request.parent_capability_id.as_str(),
            verified.id.clone(),
            request.requested_share_bps,
        )?;
    }

    Ok(())
}

/// Verify a capability token under a negotiated optional-feature profile.
/// The peer profile is accepted so federation callers can keep one call
/// surface, but Chio-owned capability schemas are single-version until first
/// release.
pub fn verify_capability_with_negotiation(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    peer: &CapabilityNegotiation,
) -> Result<VerifiedCapability, CapabilityError> {
    validate_peer_capabilities(peer)?;
    let aggregate_budget_enabled = peer.supports(AGGREGATE_INVOCATION_BUDGET);
    let cumulative_approval_enabled = peer.supports(CUMULATIVE_APPROVAL_BUDGET);
    let BaseVerification {
        verified,
        issuer_key,
    } = verify_capability_base(
        token,
        keys,
        clock,
        aggregate_budget_enabled,
        cumulative_approval_enabled,
    )?;
    verify_negotiated_aggregate_budget(token, &issuer_key, aggregate_budget_enabled, None)?;
    verify_negotiated_cumulative_approval(token, &issuer_key, cumulative_approval_enabled, None)?;
    verify_local_delegation(token)?;
    let mut budgets = NoopBudgetRegistry;
    admit_delegated_budget(&verified, &mut budgets)?;
    Ok(verified)
}

/// Resolver returning the trust-root scope hash bound to a given issuer
/// key id. Kernels supply this so the verifier can bind
/// `attenuation_proof.parent_scope_hash` to the issuing CA's authority
/// hash on direct-issue attenuated tokens.
pub trait TrustRootResolver {
    /// Resolve the trust-root scope hash for `issuer`, returning `None`
    /// when the issuer has no registered authority hash. The verifier
    /// treats `None` as a fail-closed deny for attenuated tokens that require
    /// chain binding.
    fn trust_root_scope_hash(&self, issuer: &KeyId) -> Option<ScopeHash>;
}

impl<F> TrustRootResolver for F
where
    F: Fn(&KeyId) -> Option<ScopeHash>,
{
    fn trust_root_scope_hash(&self, issuer: &KeyId) -> Option<ScopeHash> {
        (self)(issuer)
    }
}

/// Negotiated optional-feature profile and authenticated family-root evidence.
#[derive(Debug, Clone, Copy)]
pub struct CapabilityFeatureContext<'a> {
    pub peer: &'a CapabilityNegotiation,
    pub direct_root: Option<&'a CapabilityToken>,
}

/// Signed ancestor evidence in root-to-parent order. An empty slice retains
/// the existing verifier behavior, including rejection of multi-hop narrowed
/// chains that have no authenticated intermediate scopes.
#[derive(Debug, Clone, Copy)]
pub struct CapabilityEvidenceContext<'a> {
    pub features: CapabilityFeatureContext<'a>,
    pub ancestors: &'a [CapabilityToken],
}

/// Chain-binding entry point. Verify a capability token while also
/// enforcing the chain-binding rule required for delegation soundness.
///
/// In addition to the checks in [`verify_capability_with_budgets`], this
/// entry point checks tokens that carry an `attenuation_proof`
/// whose `parent_scope_hash` matches either:
///
/// - `trust_root_scope_hash` (when the delegation chain is empty: a
///   direct issue from the trust-root authority binds the witness to the
///   verifier-known authority hash); or
/// - `delegation_chain.last().scope_hash` (when delegation has occurred:
///   the witness binds to the predecessor's signed scope_hash).
///
/// A plain token and every pass-through link must commit to the pinned
/// issuer scope. A narrowed child requires an authenticated parent scope.
pub fn verify_capability_with_trust_root(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    trust_root_scope_hash: &ScopeHash,
) -> Result<VerifiedCapability, CapabilityError> {
    let BaseVerification { verified, .. } =
        verify_capability_base(token, keys, clock, false, false)?;
    verify_chain_binding_with_trust_root(token, trust_root_scope_hash)?;

    Ok(verified)
}

/// Resolver-driven variant of [`verify_capability_with_trust_root`].
///
/// Kernels that maintain a per-issuer trust-root registry pass a
/// [`TrustRootResolver`] so the verifier can pick the correct authority
/// hash without leaking the registry shape into the verifier surface.
pub fn verify_capability_with_resolver(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    trust_root: &dyn TrustRootResolver,
) -> Result<VerifiedCapability, CapabilityError> {
    let BaseVerification { verified, .. } =
        verify_capability_base(token, keys, clock, false, false)?;
    verify_chain_binding_with_resolver(token, trust_root)?;

    Ok(verified)
}

/// Full verifier entry point for current capability semantics without signed
/// optional-family root evidence.
pub fn verify_capability_full(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    peer: &CapabilityNegotiation,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> Result<VerifiedCapability, CapabilityError> {
    verify_capability_full_with_root(
        token,
        keys,
        clock,
        CapabilityFeatureContext {
            peer,
            direct_root: None,
        },
        trust_root,
        budgets,
    )
}

/// Full verifier entry point with authenticated optional-family root evidence
/// for delegated tokens.
pub fn verify_capability_full_with_root(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    features: CapabilityFeatureContext<'_>,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> Result<VerifiedCapability, CapabilityError> {
    verify_capability_full_with_evidence(
        token,
        keys,
        clock,
        CapabilityEvidenceContext {
            features,
            ancestors: &[],
        },
        trust_root,
        budgets,
    )
}

/// Full verification with signed scope evidence for recursive delegation.
/// Ancestor evidence is untrusted input and is verified before budget admission.
/// Missing evidence keeps the existing fail-closed chain-binding behavior.
pub fn verify_capability_full_with_evidence(
    token: &CapabilityToken,
    keys: &dyn RoleKeyResolver,
    clock: &dyn Clock,
    evidence: CapabilityEvidenceContext<'_>,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> Result<VerifiedCapability, CapabilityError> {
    let CapabilityEvidenceContext {
        features,
        ancestors,
    } = evidence;
    let CapabilityFeatureContext { peer, direct_root } = features;
    validate_peer_capabilities(peer)?;
    let aggregate_budget_enabled = peer.supports(AGGREGATE_INVOCATION_BUDGET);
    let cumulative_approval_enabled = peer.supports(CUMULATIVE_APPROVAL_BUDGET);
    let BaseVerification {
        mut verified,
        issuer_key,
    } = verify_capability_base(
        token,
        keys,
        clock,
        aggregate_budget_enabled,
        cumulative_approval_enabled,
    )?;
    if let Some(root) = direct_root {
        verify_capability_base(
            root,
            keys,
            clock,
            aggregate_budget_enabled,
            cumulative_approval_enabled,
        )?;
    }
    verify_negotiated_aggregate_budget(token, &issuer_key, aggregate_budget_enabled, direct_root)?;
    verify_negotiated_cumulative_approval(
        token,
        &issuer_key,
        cumulative_approval_enabled,
        direct_root,
    )?;
    // A negotiated, signed direct root supplies the complete parent for a
    // single hop. Require the full ordered evidence for recursive narrowing.
    let lineage = match (ancestors, token.delegation_chain.as_slice(), direct_root) {
        ([], [_], Some(root)) => core::slice::from_ref(root),
        ([], _, Some(_)) => {
            return Err(CapabilityError::AttenuationViolation(
                "unused direct root evidence".to_string(),
            ));
        }
        _ => ancestors,
    };
    if lineage.is_empty() {
        verify_chain_binding_with_negotiation(token, peer, trust_root)?;
    } else {
        verify_delegation_chain_shape(token)?;
        lineage::verify_signed_lineage(token, lineage, keys, clock, features, trust_root)?;
    }
    // A capability id and grant projection do not identify the signed
    // caveats, delegation prefix or share. Capture the full signing input
    // before mutating budgets for both admission and later corroboration.
    verified.verified_body = Some(signing_body_hash(token)?);
    admit_delegated_budget(&verified, budgets)?;
    Ok(verified)
}

fn signing_body_hash(token: &CapabilityToken) -> Result<chio_core_types::Hash, CapabilityError> {
    let canonical = chio_core_types::crypto::canonical_json_bytes(&token.signing_body())
        .map_err(map_optional_feature_error)?;
    Ok(chio_core_types::sha256(&canonical))
}

#[path = "capability_verify/lineage.rs"]
mod lineage;

fn validate_peer_capabilities(peer: &CapabilityNegotiation) -> Result<(), CapabilityError> {
    peer.validate().map_err(|error| {
        CapabilityError::AttenuationViolation(format!(
            "invalid capability negotiation profile: {error}"
        ))
    })
}

fn token_uses_cumulative_approval(token: &CapabilityToken) -> bool {
    token.scope.has_cumulative_approval()
        || token
            .delegation_chain
            .iter()
            .any(|link| link.cumulative_approval.is_some())
        || token
            .attenuation_proof
            .as_ref()
            .is_some_and(|proof| proof.normalized_subset_proof.cumulative_approval.is_some())
}

fn token_uses_aggregate_budget(token: &CapabilityToken) -> bool {
    token.aggregate_invocation_budget.is_some()
        || token
            .delegation_chain
            .iter()
            .any(|link| link.aggregate_budget.is_some())
        || token
            .attenuation_proof
            .as_ref()
            .is_some_and(|proof| proof.normalized_subset_proof.aggregate_budget.is_some())
}

/// Only `issuer_key`, the key that verified `token`, reaches the family-root
/// check: a root signed by any other trusted key is refused.
fn verify_negotiated_aggregate_budget(
    token: &CapabilityToken,
    issuer_key: &PublicKey,
    enabled: bool,
    direct_root: Option<&CapabilityToken>,
) -> Result<(), CapabilityError> {
    if !enabled {
        if token_uses_aggregate_budget(token)
            || direct_root.is_some_and(token_uses_aggregate_budget)
        {
            return Err(CapabilityError::AttenuationViolation(
                "aggregate_invocation_budget was not negotiated".to_string(),
            ));
        }
        return Ok(());
    }

    verify_aggregate_invocation_budget(token, core::slice::from_ref(issuer_key), direct_root)
        .map(|_| ())
        .map_err(map_optional_feature_error)
}

/// Only `issuer_key`, the key that verified `token`, reaches the family-root
/// check: a root signed by any other trusted key is refused.
fn verify_negotiated_cumulative_approval(
    token: &CapabilityToken,
    issuer_key: &PublicKey,
    enabled: bool,
    direct_root: Option<&CapabilityToken>,
) -> Result<(), CapabilityError> {
    if !enabled {
        if token_uses_cumulative_approval(token)
            || direct_root.is_some_and(token_uses_cumulative_approval)
        {
            return Err(CapabilityError::AttenuationViolation(
                "cumulative_approval_budget was not negotiated".to_string(),
            ));
        }
        return Ok(());
    }

    verify_cumulative_approval_constraints(token, core::slice::from_ref(issuer_key), direct_root)
        .map(|_| ())
        .map_err(map_optional_feature_error)
}

fn map_optional_feature_error(error: CoreError) -> CapabilityError {
    match error {
        CoreError::SignatureRejected
        | CoreError::SignatureVerificationFailed
        | CoreError::InvalidSignature(_) => CapabilityError::InvalidSignature,
        CoreError::AttenuationViolation { reason }
        | CoreError::DelegationChainBroken { reason }
        | CoreError::ScopeMismatch { reason } => CapabilityError::AttenuationViolation(reason),
        other => CapabilityError::Internal(other.to_string()),
    }
}

fn verify_local_delegation(token: &CapabilityToken) -> Result<(), CapabilityError> {
    if token.requires_chain_binding() || !token.delegation_chain.is_empty() {
        token
            .validate_ordinary_delegation()
            .map_err(map_optional_feature_error)?;
    }
    Ok(())
}

fn verify_delegation_chain_shape(token: &CapabilityToken) -> Result<(), CapabilityError> {
    validate_delegation_chain(
        &token.delegation_chain,
        None,
        &token.issuer,
        token.keys.as_ref(),
    )
    .map_err(|err| CapabilityError::AttenuationViolation(err.to_string()))?;
    verify_final_delegatee(token)
}

fn verify_final_delegatee(token: &CapabilityToken) -> Result<(), CapabilityError> {
    let Some(final_link) = token.delegation_chain.last() else {
        return Ok(());
    };
    if final_link.delegatee != token.subject {
        return Err(CapabilityError::AttenuationViolation(
            "delegation chain final delegatee does not match capability subject".to_string(),
        ));
    }
    Ok(())
}

fn verify_chain_binding_with_trust_root(
    token: &CapabilityToken,
    trust_root_scope_hash: &ScopeHash,
) -> Result<(), CapabilityError> {
    verify_final_delegatee(token)?;
    token
        .validate_ordinary_scope(trust_root_scope_hash)
        .map_err(map_optional_feature_error)
}

fn verify_chain_binding_with_resolver(
    token: &CapabilityToken,
    trust_root: &dyn TrustRootResolver,
) -> Result<(), CapabilityError> {
    let issuer_root = trust_root
        .trust_root_scope_hash(&token.issuer)
        .ok_or_else(|| {
            CapabilityError::AttenuationViolation(
                "chain-binding: no trust-root scope hash registered for issuer".to_string(),
            )
        })?;
    verify_chain_binding_with_trust_root(token, &issuer_root)
}

fn verify_chain_binding_with_negotiation(
    token: &CapabilityToken,
    peer: &CapabilityNegotiation,
    trust_root: &dyn TrustRootResolver,
) -> Result<(), CapabilityError> {
    if token.requires_chain_binding() {
        let chain_binding_enabled = peer
            .features
            .get(chio_core_types::capability::features::DELEGATION_CHAIN_BINDING)
            .copied()
            .unwrap_or(true);
        if !chain_binding_enabled {
            return Err(CapabilityError::AttenuationViolation(
                "chain-binding: peer disabled delegation_chain_binding; attenuated tokens are rejected".to_string(),
            ));
        }
    }
    verify_chain_binding_with_resolver(token, trust_root)
}

#[cfg(test)]
#[path = "capability_verify_tests.rs"]
mod tests;
