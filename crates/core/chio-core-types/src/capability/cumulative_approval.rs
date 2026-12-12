use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_json_bytes, JsonObject};
use crate::crypto::{
    ensure_schema_role, sha256_hex, sign_wrapped_for_identity, verify_wrapped, wrapped_verdict,
    AuthorityRole, KeyId, PublicKey, RoleSigner, Signature, Signer,
};
use crate::error::{Error, Result};

use super::attenuation::{
    scope_hash, validate_delegable_attenuation_with, validate_delegation_chain,
    validate_first_hop_declarations, validate_parent_declarations, Attenuation, DelegationParent,
    ScopeHash,
};
use super::scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant};
use super::token::{CapabilityToken, CapabilityTokenBody};
use super::validation::{validate_parent_relative_budget_share_bps, MAX_BUDGET_SHARE_BPS};

pub const CUMULATIVE_APPROVAL_ROOT_SCHEMA: &str = "chio.cumulative-approval-root.v1";
pub const MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER: usize = 64;

const ROOT_COMMITMENT_DOMAIN: &[u8] = b"chio.cumulative-approval-root-commitment.v1\0";
/// The digest names a root binding by its signed content, never by its
/// signature bytes: signing is hedged, so two signatures over one body differ.
const ROOT_BINDING_DIGEST_DOMAIN: &[u8] = b"chio.cumulative-approval-root-binding-digest.v2\0";
const ROOT_GRANT_HASH_DOMAIN: &[u8] = b"chio.cumulative-approval-root-grant.v1\0";
const FAMILY_KEY_DOMAIN: &[u8] = b"chio.cumulative-approval-family-key.v1\0";
const DIRECT_KEY_DOMAIN: &[u8] = b"chio.cumulative-approval-direct-key.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeApprovalRootBindingBody {
    pub schema: String,
    pub signer_key_epoch: u64,
    pub root_capability_id: String,
    pub root_capability_hash: String,
    pub root_issuer: KeyId,
    pub root_subject: KeyId,
    pub root_scope_hash: ScopeHash,
    pub root_grant_hash: String,
    pub approval_budget_id: String,
    pub approval_budget_epoch: u64,
    pub threshold: MonetaryAmount,
    pub root_expires_at: u64,
}

impl<'de> Deserialize<'de> for CumulativeApprovalRootBindingBody {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            signer_key_epoch: u64,
            root_capability_id: String,
            root_capability_hash: String,
            root_issuer: KeyId,
            root_subject: KeyId,
            root_scope_hash: ScopeHash,
            root_grant_hash: String,
            approval_budget_id: String,
            approval_budget_epoch: u64,
            threshold: JsonObject<MonetaryAmount>,
            root_expires_at: u64,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        let body = Self {
            schema: wire.schema,
            signer_key_epoch: wire.signer_key_epoch,
            root_capability_id: wire.root_capability_id,
            root_capability_hash: wire.root_capability_hash,
            root_issuer: wire.root_issuer,
            root_subject: wire.root_subject,
            root_scope_hash: wire.root_scope_hash,
            root_grant_hash: wire.root_grant_hash,
            approval_budget_id: wire.approval_budget_id,
            approval_budget_epoch: wire.approval_budget_epoch,
            threshold: wire.threshold.0,
            root_expires_at: wire.root_expires_at,
        };
        body.validate_schema().map_err(serde::de::Error::custom)?;
        Ok(body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeApprovalRootBinding {
    pub body: CumulativeApprovalRootBindingBody,
    pub signature: Signature,
}

impl<'de> Deserialize<'de> for CumulativeApprovalRootBinding {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            body: CumulativeApprovalRootBindingBody,
            signature: Signature,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            body: wire.body,
            signature: wire.signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeApprovalBindingMarker {
    approval_budget_id: String,
    approval_budget_epoch: u64,
    currency: String,
    root_binding_digest: String,
}

impl<'de> Deserialize<'de> for CumulativeApprovalBindingMarker {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            approval_budget_id: String,
            approval_budget_epoch: u64,
            currency: String,
            root_binding_digest: String,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            approval_budget_id: wire.approval_budget_id,
            approval_budget_epoch: wire.approval_budget_epoch,
            currency: wire.currency,
            root_binding_digest: wire.root_binding_digest,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeApprovalDelegationMarker {
    bindings: Vec<CumulativeApprovalBindingMarker>,
}

impl<'de> Deserialize<'de> for CumulativeApprovalDelegationMarker {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            bindings: Vec<CumulativeApprovalBindingMarker>,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            bindings: wire.bindings,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCumulativeApprovalConstraint {
    pub grant_index: usize,
    pub authority_id: KeyId,
    pub owner_id: String,
    pub approval_budget_id: String,
    pub approval_budget_epoch: u64,
    pub authority_threshold: MonetaryAmount,
    pub threshold: MonetaryAmount,
    pub root_grant_hash: String,
    pub delegation_root_id: Option<String>,
    pub root_binding_digest: Option<String>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct CumulativeApprovalRootCommitment {
    signer_key_epoch: u64,
    root_capability_id: String,
    root_issuer: KeyId,
    root_subject: KeyId,
    root_scope_hash: ScopeHash,
    root_grant_hash: String,
    root_issued_at: u64,
    root_expires_at: u64,
    approval_budget_id: String,
    approval_budget_epoch: u64,
    threshold: MonetaryAmount,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct CumulativeApprovalDirectOwner<'a> {
    root_capability_id: &'a str,
    root_issuer: &'a KeyId,
    root_grant_hash: &'a str,
    approval_budget_id: &'a str,
    approval_budget_epoch: u64,
    currency: &'a str,
}

impl CumulativeApprovalRootBindingBody {
    fn validate_schema(&self) -> Result<()> {
        if self.schema != CUMULATIVE_APPROVAL_ROOT_SCHEMA {
            return Err(violation(format!(
                "unsupported cumulative approval root schema {}",
                self.schema
            )));
        }
        if self.root_capability_id.is_empty() {
            return Err(violation(
                "cumulative approval root capability id must not be empty",
            ));
        }
        for (field, hash) in [
            ("root_capability_hash", &self.root_capability_hash),
            ("root_scope_hash", &self.root_scope_hash),
            ("root_grant_hash", &self.root_grant_hash),
        ] {
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(violation(format!(
                    "cumulative approval {field} must be lowercase SHA-256 hex"
                )));
            }
        }
        validate_approval_budget_id(&self.approval_budget_id)?;
        validate_amount(&self.threshold)
    }

    fn delegation_binding_marker(&self) -> Result<CumulativeApprovalBindingMarker> {
        self.validate_schema()?;
        Ok(CumulativeApprovalBindingMarker {
            approval_budget_id: self.approval_budget_id.clone(),
            approval_budget_epoch: self.approval_budget_epoch,
            currency: self.threshold.currency.clone(),
            root_binding_digest: domain_hash(ROOT_BINDING_DIGEST_DOMAIN, self)?,
        })
    }
}

impl CumulativeApprovalRootBinding {
    pub fn sign(body: CumulativeApprovalRootBindingBody, signer: &RoleSigner) -> Result<Self> {
        ensure_schema_role(CUMULATIVE_APPROVAL_ROOT_SCHEMA, signer.role())?;
        body.validate_schema()?;
        let key = signer.public_key()?;
        if key.id() != body.root_issuer {
            return Err(Error::SignerKeyMismatch);
        }
        let (outcome, _) =
            sign_wrapped_for_identity(signer, &key, CUMULATIVE_APPROVAL_ROOT_SCHEMA, &body)?;
        Ok(Self {
            body,
            signature: outcome.signature,
        })
    }

    /// Verify under the issuer key independently resolved for the Capability role.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        ensure_schema_role(CUMULATIVE_APPROVAL_ROOT_SCHEMA, AuthorityRole::Capability)?;
        if self.body.root_issuer != pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        self.body.validate_schema()?;
        wrapped_verdict(verify_wrapped(
            pinned,
            CUMULATIVE_APPROVAL_ROOT_SCHEMA,
            &self.body,
            &self.signature,
        ))
    }

    /// Digest of the signed body only. Callers must verify the signature
    /// before they trust a binding this digest names.
    pub fn digest(&self) -> Result<String> {
        domain_hash(ROOT_BINDING_DIGEST_DOMAIN, &self.body)
    }

    pub(crate) fn family_owner_id(&self) -> Result<String> {
        domain_hash(FAMILY_KEY_DOMAIN, &self.body)
    }

    pub(crate) fn canonical_eq(&self, other: &Self) -> bool {
        canonical_json_bytes(self)
            .and_then(|left| canonical_json_bytes(other).map(|right| left == right))
            .unwrap_or(false)
    }
}

impl CumulativeApprovalDelegationMarker {
    pub fn bindings(&self) -> &[CumulativeApprovalBindingMarker] {
        &self.bindings
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.bindings.is_empty()
            || self.bindings.len() > MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER
        {
            return Err(violation(format!(
                "cumulative approval delegation marker must contain 1 to {} bindings",
                MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER
            )));
        }
        for binding in &self.bindings {
            validate_approval_budget_id(&binding.approval_budget_id)?;
            validate_currency(&binding.currency)?;
            if binding.root_binding_digest.len() != 64
                || !binding
                    .root_binding_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(violation(
                    "cumulative approval root binding digest must be lowercase SHA-256 hex",
                ));
            }
        }
        if self
            .bindings
            .array_windows::<2>()
            .any(|pair| pair.first() >= pair.get(1))
        {
            return Err(violation(
                "cumulative approval delegation bindings must be sorted and unique",
            ));
        }
        Ok(())
    }

    pub(crate) fn is_subset_of(&self, parent: &Self) -> bool {
        self.bindings
            .iter()
            .all(|binding| parent.bindings.binary_search(binding).is_ok())
    }
}

pub(crate) fn cumulative_approval_delegation_marker(
    scope: &ChioScope,
) -> Result<Option<CumulativeApprovalDelegationMarker>> {
    let mut bindings = Vec::new();
    for grant in &scope.grants {
        for constraint in &grant.constraints {
            if let Some(binding) = constraint.cumulative_approval_root_binding() {
                bindings.push(binding.body.delegation_binding_marker()?);
            }
        }
    }
    checked_marker(bindings)
}

fn checked_marker(
    mut bindings: Vec<CumulativeApprovalBindingMarker>,
) -> Result<Option<CumulativeApprovalDelegationMarker>> {
    bindings.sort_unstable();
    bindings.dedup();
    if bindings.is_empty() {
        return Ok(None);
    }
    let marker = CumulativeApprovalDelegationMarker { bindings };
    marker.validate()?;
    Ok(Some(marker))
}

pub(crate) fn bind_family_roots(
    body: &mut CapabilityTokenBody,
    signer_key_epoch: u64,
    signer: &RoleSigner,
) -> Result<()> {
    bind_family_roots_with(body, signer_key_epoch, |binding_body| {
        CumulativeApprovalRootBinding::sign(binding_body, signer)
    })
}

fn bind_family_roots_with(
    body: &mut CapabilityTokenBody,
    signer_key_epoch: u64,
    mut sign: impl FnMut(CumulativeApprovalRootBindingBody) -> Result<CumulativeApprovalRootBinding>,
) -> Result<()> {
    if !body.delegation_chain.is_empty() {
        return Err(violation(
            "cumulative approval family root must have an empty delegation chain",
        ));
    }
    // Validate every constraint and the complete deduplicated marker before
    // asking the signer for even the first root signature.
    let mut targets = Vec::new();
    let mut markers = Vec::new();
    for (grant_index, grant) in body.scope.grants.iter().enumerate() {
        for (constraint_index, constraint) in grant.constraints.iter().enumerate() {
            if let Constraint::RequireCumulativeApprovalAbove {
                threshold,
                approval_budget_id,
                approval_budget_epoch,
                cumulative_approval_root_binding,
            } = constraint
            {
                if cumulative_approval_root_binding.is_some() {
                    return Err(violation(
                        "cumulative approval family-root issuance requires unbound constraints",
                    ));
                }
                validate_amount(threshold)?;
                validate_approval_budget_id(approval_budget_id)?;
                if grant.operations.contains(&Operation::Delegate) {
                    let binding_body = root_binding_body(
                        body,
                        root_grant_hash(grant)?,
                        threshold,
                        approval_budget_id,
                        *approval_budget_epoch,
                        signer_key_epoch,
                    )?;
                    markers.push(binding_body.delegation_binding_marker()?);
                    targets.push((grant_index, constraint_index, binding_body));
                }
            }
        }
    }
    if checked_marker(markers)?.is_none() {
        return Err(violation(
            "cumulative approval family-root issuance found no delegable constraint",
        ));
    }
    for (grant_index, constraint_index, binding_body) in targets {
        let binding = sign(binding_body)?;
        body.scope
            .grants
            .get_mut(grant_index)
            .and_then(|grant| grant.constraints.get_mut(constraint_index))
            .ok_or_else(|| Error::AttenuationViolation {
                reason: "cumulative approval target disappeared".into(),
            })?
            .set_cumulative_approval_root_binding(Some(binding))?;
    }
    Ok(())
}

pub(crate) fn validate_cumulative_approval_body(body: &CapabilityTokenBody) -> Result<()> {
    validate_scope_shape(
        &body.scope,
        !body.delegation_chain.is_empty(),
        body.expires_at,
    )
}

pub(crate) fn validate_cumulative_approval_token(token: &CapabilityTokenBody) -> Result<()> {
    validate_cumulative_approval_body(token)?;
    if token.delegation_chain.is_empty() {
        for grant in &token.scope.grants {
            let grant_hash = root_grant_hash(grant)?;
            for constraint in &grant.constraints {
                if let Constraint::RequireCumulativeApprovalAbove {
                    threshold,
                    approval_budget_id,
                    approval_budget_epoch,
                    cumulative_approval_root_binding: Some(binding),
                } = constraint
                {
                    validate_binding_matches_root(
                        binding,
                        token,
                        &grant_hash,
                        threshold,
                        approval_budget_id,
                        *approval_budget_epoch,
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_cumulative_approval_bindings(
    scope: &ChioScope,
    pinned: &PublicKey,
) -> Result<()> {
    for grant in &scope.grants {
        for constraint in &grant.constraints {
            if let Some(binding) = constraint.cumulative_approval_root_binding() {
                if !binding.verify_signature(pinned)? {
                    return Err(Error::SignatureVerificationFailed);
                }
            }
        }
    }
    Ok(())
}

/// Check each independently carried signature before allowing a re-signed
/// copy of the same binding in a proposed delegation.
pub(super) fn validate_delegable_scope(
    parent: &ChioScope,
    child: &ChioScope,
    issuer_key: &PublicKey,
) -> Result<()> {
    verify_cumulative_approval_bindings(parent, issuer_key)?;
    verify_cumulative_approval_bindings(child, issuer_key)?;
    validate_authenticated_attenuation(parent, child)
}

// Both callers authenticate each binding under the same issuer key first.
// Keep ordinary scope and unverified witness checks on exact signed copies.
fn validate_authenticated_attenuation(parent: &ChioScope, child: &ChioScope) -> Result<()> {
    validate_delegable_attenuation_with(parent, child, |descendant, ancestor| {
        descendant.is_subset_of_with(ancestor, |left, right| left.body == right.body)
    })
}

/// Pass the single Capability key resolved for this token. Token verification
/// authenticates each carried root binding under that same key.
pub fn verify_cumulative_approval_constraints(
    token: &CapabilityToken,
    trusted_issuers: &[PublicKey],
    direct_root: Option<&CapabilityToken>,
) -> Result<Vec<VerifiedCumulativeApprovalConstraint>> {
    let [issuer] = trusted_issuers else {
        return Err(violation("expected exactly one resolved capability issuer"));
    };
    if issuer.id() != token.issuer {
        return Err(violation(
            "cumulative approval capability issuer is not trusted",
        ));
    }
    if !token.verify_signature(issuer)? {
        return Err(Error::SignatureVerificationFailed);
    }
    if token.delegation_chain.is_empty() {
        if direct_root.is_some() {
            return Err(violation(
                "direct cumulative approval capability received unexpected root evidence",
            ));
        }
        return verified_direct(token, issuer);
    }

    validate_delegation_chain(
        &token.delegation_chain,
        None,
        &token.issuer,
        token.keys.as_ref(),
    )?;
    let root = direct_root.ok_or_else(|| {
        violation("delegated cumulative approval capability requires direct-root evidence")
    })?;
    verified_descendant(token, root, issuer)
}

fn validate_scope_shape(scope: &ChioScope, delegated: bool, expires_at: u64) -> Result<()> {
    for grant in &scope.grants {
        for constraint in &grant.constraints {
            let Constraint::RequireCumulativeApprovalAbove {
                threshold,
                approval_budget_id,
                approval_budget_epoch,
                cumulative_approval_root_binding,
            } = constraint
            else {
                continue;
            };
            validate_amount(threshold)?;
            validate_approval_budget_id(approval_budget_id)?;
            let binding_required = delegated || grant.operations.contains(&Operation::Delegate);
            match (binding_required, cumulative_approval_root_binding.as_ref()) {
                (true, None) => {
                    return Err(violation(
                        "delegable or delegated cumulative approval constraint requires a root binding",
                    ));
                }
                (false, Some(_)) => {
                    return Err(violation(
                        "nondelegable direct cumulative approval constraint must not carry a root binding",
                    ));
                }
                (_, Some(binding)) => {
                    binding.body.validate_schema()?;
                    let root_threshold = &binding.body.threshold;
                    if binding.body.approval_budget_id != *approval_budget_id
                        || binding.body.approval_budget_epoch != *approval_budget_epoch
                        || root_threshold.currency != threshold.currency
                        || threshold.units > root_threshold.units
                        || expires_at > binding.body.root_expires_at
                    {
                        return Err(violation(
                            "cumulative approval constraint changed fields fixed by its root binding",
                        ));
                    }
                }
                (false, None) => {}
            }
        }
    }
    Ok(())
}

fn verified_direct(
    token: &CapabilityToken,
    issuer: &PublicKey,
) -> Result<Vec<VerifiedCumulativeApprovalConstraint>> {
    validate_cumulative_approval_token(&token.body())?;
    if issuer.id() != token.issuer {
        return Err(violation("cumulative approval root issuer is not trusted"));
    }
    // Both direct admission and descendant verification authenticate this root.
    // A valid signature alone does not enforce its declared reductions.
    validate_parent_declarations(token)?;
    project_verified(token)
}

/// Called only after the issuer has checked the child schema, delegator
/// table and signed link. No generic attenuation witness is inferred here.
pub(super) fn validate_first_hop_issuance(
    body: &CapabilityTokenBody,
    parent: DelegationParent<'_>,
) -> Result<()> {
    let [link] = body.delegation_chain.as_slice() else {
        return Err(Error::DelegationChainBroken {
            reason: "cumulative descendant issuance requires exactly one delegation link".into(),
        });
    };
    let root = parent.token;
    if !root.delegation_chain.is_empty() {
        return Err(violation(
            "cumulative approval root evidence is not a direct token",
        ));
    }
    if body.issuer != parent.issuer_key.id() || root.issuer != body.issuer {
        return Err(Error::SignerKeyMismatch);
    }
    let authorized = parent.validated_scope_hash(link.timestamp)?;
    verify_cumulative_approval_bindings(&body.scope, parent.issuer_key)?;
    if cumulative_approval_delegation_marker(&root.scope)?.is_none()
        || cumulative_approval_delegation_marker(&body.scope)?.is_none()
    {
        return Err(violation(
            "cumulative descendant issuance requires bound root and child constraints",
        ));
    }
    validate_authenticated_transition(body, root, parent.issuer_key, &authorized, None, &[])
}

fn verified_descendant(
    token: &CapabilityToken,
    root: &CapabilityToken,
    issuer: &PublicKey,
) -> Result<Vec<VerifiedCumulativeApprovalConstraint>> {
    if !root.delegation_chain.is_empty() {
        return Err(violation(
            "cumulative approval root evidence is not a direct token",
        ));
    }
    if issuer.id() != root.issuer {
        return Err(violation("cumulative approval root issuer is not trusted"));
    }
    if !root.verify_signature(issuer)? {
        return Err(Error::SignatureVerificationFailed);
    }
    let authorized = scope_hash(&root.scope)?;
    if token.attenuation_proof.is_some() {
        token.validate_chain_binding(&authorized)?;
    }
    validate_authenticated_transition(
        &token.body(),
        root,
        issuer,
        &authorized,
        token.budget_share_bps,
        token.scope_attenuations.as_deref().unwrap_or_default(),
    )?;
    project_verified(token)
}

// Both callers checked the issuer pin, the link signatures, and each inner
// signature independently. Only now may re-signed copies compare by body.
fn validate_authenticated_transition(
    token: &CapabilityTokenBody,
    root: &CapabilityToken,
    issuer: &PublicKey,
    authorized: &ScopeHash,
    child_share: Option<u16>,
    token_steps: &[Attenuation],
) -> Result<()> {
    let first = token
        .delegation_chain
        .first()
        .ok_or_else(|| violation("delegated capability has no first delegation link"))?;
    let final_link = token
        .delegation_chain
        .last()
        .ok_or_else(|| violation("delegated capability has no final delegation link"))?;
    if final_link.delegatee != token.subject {
        return Err(violation(
            "delegation chain final delegatee does not match capability subject",
        ));
    }
    if first.capability_id != root.id || first.delegator != root.subject {
        return Err(violation(
            "delegation chain does not originate from the authenticated root token",
        ));
    }
    if &first.scope_hash != authorized {
        return Err(violation(
            "first delegation link scope hash does not match the authenticated root token",
        ));
    }
    if first.timestamp < root.issued_at || first.timestamp >= root.expires_at {
        return Err(violation(
            "first delegation link is outside the authenticated root validity window",
        ));
    }
    if token.issued_at < final_link.timestamp {
        return Err(violation(
            "delegated capability was issued before its final delegation link",
        ));
    }
    let verified_root = verified_direct(root, issuer)?;
    if token.delegation_chain.len() > 1
        && (!verified_root.is_empty()
            || token.scope.has_cumulative_approval()
            || token
                .delegation_chain
                .iter()
                .any(|link| link.cumulative_approval.is_some()))
    {
        return Err(violation(
            "multi-hop cumulative approval family delegation requires per-hop signed child-scope witnesses",
        ));
    }
    let root_marker = cumulative_approval_delegation_marker(&root.scope)?;
    if !delegation_marker_is_subset(first.cumulative_approval.as_ref(), root_marker.as_ref()) {
        return Err(violation(
            "first delegation link carries cumulative approval bindings outside the authenticated root",
        ));
    }
    validate_cumulative_approval_token(token)?;
    let descendant_marker = cumulative_approval_delegation_marker(&token.scope)?;
    if !delegation_marker_is_subset(descendant_marker.as_ref(), root_marker.as_ref()) {
        return Err(violation(
            "descendant cumulative approval bindings do not originate from the authenticated root",
        ));
    }
    if root_marker.is_some() || descendant_marker.is_some() {
        if first.cumulative_approval != descendant_marker {
            return Err(violation(
                "final delegation link changed or omitted cumulative approval markers",
            ));
        }
        if root.aggregate_invocation_budget.is_some()
            || token.aggregate_invocation_budget.is_some()
            || first.aggregate_budget.is_some()
        {
            return Err(violation(
                "cumulative approval family cannot carry aggregate invocation evidence",
            ));
        }
        if root.security_binding()?.is_some() {
            return Err(violation(
                "delegation cannot preserve the parent security binding",
            ));
        }
        validate_parent_relative_budget_share_bps(
            root.budget_share_bps,
            child_share.unwrap_or(MAX_BUDGET_SHARE_BPS),
        )?;
        if token.expires_at <= token.issued_at {
            return Err(violation(
                "cumulative approval child must expire after issuance",
            ));
        }
    }
    // A signed first hop can declare reductions even without a cumulative
    // constraint. Only a single hop binds both endpoints to this transition.
    if token.delegation_chain.len() == 1 {
        validate_first_hop_declarations(root, &token.scope, token.expires_at, &first.attenuations)?;
        if !token_steps.is_empty() {
            validate_first_hop_declarations(root, &token.scope, token.expires_at, token_steps)?;
        }
    }
    validate_authenticated_attenuation(&root.scope, &token.scope)?;
    if token.expires_at > root.expires_at {
        return Err(violation(
            "delegated capability expires after its cumulative approval root",
        ));
    }
    Ok(())
}

fn delegation_marker_is_subset(
    child: Option<&CumulativeApprovalDelegationMarker>,
    parent: Option<&CumulativeApprovalDelegationMarker>,
) -> bool {
    match (child, parent) {
        (None, _) => true,
        (Some(child), Some(parent)) => child.is_subset_of(parent),
        (Some(_), None) => false,
    }
}

fn project_verified(token: &CapabilityToken) -> Result<Vec<VerifiedCumulativeApprovalConstraint>> {
    let mut verified = Vec::new();
    for (grant_index, grant) in token.scope.grants.iter().enumerate() {
        let direct_grant_hash = root_grant_hash(grant)?;
        for constraint in &grant.constraints {
            if let Constraint::RequireCumulativeApprovalAbove {
                threshold,
                approval_budget_id,
                approval_budget_epoch,
                cumulative_approval_root_binding,
            } = constraint
            {
                let (
                    authority_id,
                    owner_id,
                    authority_threshold,
                    root_grant_hash,
                    delegation_root_id,
                    root_binding_digest,
                ) = if let Some(binding) = cumulative_approval_root_binding {
                    (
                        binding.body.root_issuer,
                        binding.family_owner_id()?,
                        binding.body.threshold.clone(),
                        binding.body.root_grant_hash.clone(),
                        Some(binding.body.root_capability_id.clone()),
                        Some(binding.digest()?),
                    )
                } else {
                    (
                        token.issuer,
                        domain_hash(
                            DIRECT_KEY_DOMAIN,
                            &CumulativeApprovalDirectOwner {
                                root_capability_id: &token.id,
                                root_issuer: &token.issuer,
                                root_grant_hash: &direct_grant_hash,
                                approval_budget_id,
                                approval_budget_epoch: *approval_budget_epoch,
                                currency: &threshold.currency,
                            },
                        )?,
                        threshold.clone(),
                        direct_grant_hash.clone(),
                        None,
                        None,
                    )
                };
                verified.push(VerifiedCumulativeApprovalConstraint {
                    grant_index,
                    authority_id,
                    owner_id,
                    approval_budget_id: approval_budget_id.clone(),
                    approval_budget_epoch: *approval_budget_epoch,
                    authority_threshold,
                    threshold: threshold.clone(),
                    root_grant_hash,
                    delegation_root_id,
                    root_binding_digest,
                });
            }
        }
    }
    Ok(verified)
}

fn validate_binding_matches_root(
    binding: &CumulativeApprovalRootBinding,
    root: &CapabilityTokenBody,
    root_grant_hash: &str,
    threshold: &MonetaryAmount,
    approval_budget_id: &str,
    approval_budget_epoch: u64,
) -> Result<()> {
    let expected_scope_hash = unbound_scope_hash(&root.scope)?;
    let expected_hash = root_commitment_hash_from_body(
        root,
        root_grant_hash,
        threshold,
        approval_budget_id,
        approval_budget_epoch,
        binding.body.signer_key_epoch,
    )?;
    let body = &binding.body;
    if body.root_capability_id != root.id
        || body.root_capability_hash != expected_hash
        || body.root_issuer != root.issuer
        || body.root_subject != root.subject
        || body.root_scope_hash != expected_scope_hash
        || body.root_grant_hash != root_grant_hash
        || body.approval_budget_id != approval_budget_id
        || body.approval_budget_epoch != approval_budget_epoch
        || body.threshold != *threshold
        || body.root_expires_at != root.expires_at
    {
        return Err(violation(
            "cumulative approval root binding does not match the direct root token",
        ));
    }
    Ok(())
}

fn root_binding_body(
    body: &CapabilityTokenBody,
    root_grant_hash: String,
    threshold: &MonetaryAmount,
    approval_budget_id: &str,
    approval_budget_epoch: u64,
    signer_key_epoch: u64,
) -> Result<CumulativeApprovalRootBindingBody> {
    Ok(CumulativeApprovalRootBindingBody {
        schema: CUMULATIVE_APPROVAL_ROOT_SCHEMA.to_string(),
        signer_key_epoch,
        root_capability_id: body.id.clone(),
        root_capability_hash: root_commitment_hash_from_body(
            body,
            &root_grant_hash,
            threshold,
            approval_budget_id,
            approval_budget_epoch,
            signer_key_epoch,
        )?,
        root_issuer: body.issuer,
        root_subject: body.subject,
        root_scope_hash: unbound_scope_hash(&body.scope)?,
        root_grant_hash,
        approval_budget_id: approval_budget_id.to_string(),
        approval_budget_epoch,
        threshold: threshold.clone(),
        root_expires_at: body.expires_at,
    })
}

fn root_commitment_hash_from_body(
    body: &CapabilityTokenBody,
    root_grant_hash: &str,
    threshold: &MonetaryAmount,
    approval_budget_id: &str,
    approval_budget_epoch: u64,
    signer_key_epoch: u64,
) -> Result<String> {
    root_commitment_hash_parts(
        &body.id,
        &body.issuer,
        &body.subject,
        &body.scope,
        body.issued_at,
        body.expires_at,
        root_grant_hash,
        threshold,
        approval_budget_id,
        approval_budget_epoch,
        signer_key_epoch,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn root_commitment_hash_parts(
    id: &str,
    issuer: &KeyId,
    subject: &KeyId,
    scope: &ChioScope,
    issued_at: u64,
    expires_at: u64,
    root_grant_hash: &str,
    threshold: &MonetaryAmount,
    approval_budget_id: &str,
    approval_budget_epoch: u64,
    signer_key_epoch: u64,
) -> Result<String> {
    domain_hash(
        ROOT_COMMITMENT_DOMAIN,
        &CumulativeApprovalRootCommitment {
            signer_key_epoch,
            root_capability_id: id.to_string(),
            root_issuer: *issuer,
            root_subject: *subject,
            root_scope_hash: unbound_scope_hash(scope)?,
            root_grant_hash: root_grant_hash.to_string(),
            root_issued_at: issued_at,
            root_expires_at: expires_at,
            approval_budget_id: approval_budget_id.to_string(),
            approval_budget_epoch,
            threshold: threshold.clone(),
        },
    )
}

fn root_grant_hash(grant: &ToolGrant) -> Result<String> {
    let mut unbound = grant.clone();
    for constraint in &mut unbound.constraints {
        constraint.clear_cumulative_approval_root_binding();
    }
    domain_hash(ROOT_GRANT_HASH_DOMAIN, &unbound)
}

fn unbound_scope_hash(scope: &ChioScope) -> Result<ScopeHash> {
    let mut unbound = scope.clone();
    for grant in &mut unbound.grants {
        for constraint in &mut grant.constraints {
            constraint.clear_cumulative_approval_root_binding();
        }
    }
    scope_hash(&unbound)
}

fn validate_amount(amount: &MonetaryAmount) -> Result<()> {
    validate_currency(&amount.currency)
}

fn validate_currency(currency: &str) -> Result<()> {
    if currency.len() != 3 || !currency.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(violation(
            "cumulative approval threshold currency must be an uppercase ISO 4217 code",
        ));
    }
    Ok(())
}

fn validate_approval_budget_id(approval_budget_id: &str) -> Result<()> {
    if approval_budget_id.is_empty() || approval_budget_id.len() > 128 {
        return Err(violation(
            "cumulative approval budget id must contain 1 to 128 bytes",
        ));
    }
    Ok(())
}

fn domain_message<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>> {
    let canonical = canonical_json_bytes(value)?;
    let mut message = Vec::with_capacity(domain.len() + canonical.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(&canonical);
    Ok(message)
}

fn domain_hash<T: Serialize>(domain: &[u8], value: &T) -> Result<String> {
    Ok(sha256_hex(&domain_message(domain, value)?))
}

fn violation(reason: impl Into<String>) -> Error {
    Error::AttenuationViolation {
        reason: reason.into(),
    }
}
