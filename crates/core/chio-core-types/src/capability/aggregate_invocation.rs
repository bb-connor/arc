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
    scope_hash, validate_delegable_attenuation, validate_delegation_chain,
    validate_first_hop_declarations, validate_parent_declarations, ScopeHash,
};
use super::cumulative_approval::validate_delegable_scope;
use super::scope::ChioScope;
use super::token::{CapabilityToken, CapabilityTokenBody};

pub const AGGREGATE_BUDGET_ROOT_SCHEMA: &str = "chio.aggregate-budget-root.v1";

const ROOT_COMMITMENT_DOMAIN: &[u8] = b"chio.aggregate-budget-root-commitment.v1\0";
/// The digest names a root binding by its signed content, never by its
/// signature bytes: signing is hedged, so two signatures over one body differ.
const ROOT_BINDING_DIGEST_DOMAIN: &[u8] = b"chio.aggregate-budget-root-binding-digest.v2\0";
const FAMILY_KEY_DOMAIN: &[u8] = b"chio.aggregate-budget-family-key.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateInvocationScope {
    Capability,
    DelegationFamily,
}

// Derived unit enums also accept externally tagged objects with null payloads.
impl<'de> Deserialize<'de> for AggregateInvocationScope {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "capability" => Ok(Self::Capability),
            "delegation_family" => Ok(Self::DelegationFamily),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["capability", "delegation_family"],
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateInvocationBudget {
    pub scope: AggregateInvocationScope,
    pub max_invocations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_binding: Option<AggregateBudgetRootBinding>,
}

impl<'de> Deserialize<'de> for AggregateInvocationBudget {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            scope: AggregateInvocationScope,
            max_invocations: u32,
            #[serde(default, deserialize_with = "present_root_binding")]
            root_binding: Option<AggregateBudgetRootBinding>,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            scope: wire.scope,
            max_invocations: wire.max_invocations,
            root_binding: wire.root_binding,
        })
    }
}

fn present_root_binding<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Option<AggregateBudgetRootBinding>, D::Error> {
    AggregateBudgetRootBinding::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateBudgetRootBindingBody {
    pub schema: String,
    pub root_capability_id: String,
    pub root_capability_hash: String,
    pub root_issuer: KeyId,
    pub root_subject: KeyId,
    pub max_invocations: u32,
    pub root_expires_at: u64,
    pub root_scope_hash: ScopeHash,
}

impl<'de> Deserialize<'de> for AggregateBudgetRootBindingBody {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            root_capability_id: String,
            root_capability_hash: String,
            root_issuer: KeyId,
            root_subject: KeyId,
            max_invocations: u32,
            root_expires_at: u64,
            root_scope_hash: ScopeHash,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        let body = Self {
            schema: wire.schema,
            root_capability_id: wire.root_capability_id,
            root_capability_hash: wire.root_capability_hash,
            root_issuer: wire.root_issuer,
            root_subject: wire.root_subject,
            max_invocations: wire.max_invocations,
            root_expires_at: wire.root_expires_at,
            root_scope_hash: wire.root_scope_hash,
        };
        body.validate_schema().map_err(serde::de::Error::custom)?;
        Ok(body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateBudgetRootBinding {
    pub body: AggregateBudgetRootBindingBody,
    pub signature: Signature,
}

impl<'de> Deserialize<'de> for AggregateBudgetRootBinding {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            body: AggregateBudgetRootBindingBody,
            signature: Signature,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            body: wire.body,
            signature: wire.signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateBudgetDelegationMarker {
    pub root_binding_digest: String,
    pub max_invocations: u32,
}

impl<'de> Deserialize<'de> for AggregateBudgetDelegationMarker {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            root_binding_digest: String,
            max_invocations: u32,
        }
        let wire = JsonObject::<Wire>::deserialize(deserializer)?.0;
        Ok(Self {
            root_binding_digest: wire.root_binding_digest,
            max_invocations: wire.max_invocations,
        })
    }
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl AggregateBudgetDelegationMarker {
    pub(crate) fn validate(&self) -> Result<()> {
        if !is_lowercase_sha256(&self.root_binding_digest) {
            return Err(violation(
                "aggregate budget root binding digest must be lowercase SHA-256 hex",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAggregateInvocationBudget {
    pub scope: AggregateInvocationScope,
    pub owner_id: String,
    pub max_invocations: u32,
    pub root_binding_digest: Option<String>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct AggregateBudgetRootCommitment {
    root_capability_id: String,
    root_issuer: KeyId,
    root_subject: KeyId,
    root_scope_hash: ScopeHash,
    root_issued_at: u64,
    root_expires_at: u64,
    aggregate_scope: AggregateInvocationScope,
    max_invocations: u32,
}

impl AggregateBudgetRootBindingBody {
    fn validate_schema(&self) -> Result<()> {
        if self.schema != AGGREGATE_BUDGET_ROOT_SCHEMA {
            return Err(violation(format!(
                "unsupported aggregate budget root schema {}",
                self.schema
            )));
        }
        if self.root_capability_id.is_empty() {
            return Err(violation(
                "aggregate budget root_capability_id must not be empty",
            ));
        }
        if !is_lowercase_sha256(&self.root_capability_hash) {
            return Err(violation(
                "aggregate budget root_capability_hash must be lowercase SHA-256 hex",
            ));
        }
        if !is_lowercase_sha256(&self.root_scope_hash) {
            return Err(violation(
                "aggregate budget root_scope_hash must be lowercase SHA-256 hex",
            ));
        }
        Ok(())
    }
}

impl AggregateBudgetRootBinding {
    pub fn sign(body: AggregateBudgetRootBindingBody, signer: &RoleSigner) -> Result<Self> {
        ensure_schema_role(AGGREGATE_BUDGET_ROOT_SCHEMA, signer.role())?;
        body.validate_schema()?;
        let key = signer.public_key()?;
        if key.id() != body.root_issuer {
            return Err(Error::SignerKeyMismatch);
        }
        let (outcome, _) =
            sign_wrapped_for_identity(signer, &key, AGGREGATE_BUDGET_ROOT_SCHEMA, &body)?;
        Ok(Self {
            body,
            signature: outcome.signature,
        })
    }

    /// Verify under the issuer key independently resolved for the Capability role.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        ensure_schema_role(AGGREGATE_BUDGET_ROOT_SCHEMA, AuthorityRole::Capability)?;
        if self.body.root_issuer != pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        self.body.validate_schema()?;
        wrapped_verdict(verify_wrapped(
            pinned,
            AGGREGATE_BUDGET_ROOT_SCHEMA,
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

    pub(crate) fn delegation_marker(&self) -> Result<AggregateBudgetDelegationMarker> {
        Ok(AggregateBudgetDelegationMarker {
            root_binding_digest: self.digest()?,
            max_invocations: self.body.max_invocations,
        })
    }
}

fn validate_aggregate_scope(scope: &ChioScope) -> Result<()> {
    if scope.has_cumulative_approval() {
        return Err(violation(
            "aggregate invocation and cumulative approval budgets cannot be combined without a joint root binding",
        ));
    }
    Ok(())
}

pub(crate) fn build_family_root_binding(
    body: &CapabilityTokenBody,
    max_invocations: u32,
    signer: &RoleSigner,
) -> Result<AggregateBudgetRootBinding> {
    validate_aggregate_scope(&body.scope)?;
    AggregateBudgetRootBinding::sign(root_binding_body(body, max_invocations)?, signer)
}

pub(crate) fn verify_aggregate_binding(
    budget: Option<&AggregateInvocationBudget>,
    pinned: &PublicKey,
) -> Result<()> {
    if let Some(binding) = budget.and_then(|budget| budget.root_binding.as_ref()) {
        if !binding.verify_signature(pinned)? {
            return Err(Error::SignatureVerificationFailed);
        }
    }
    Ok(())
}

/// Pass the single Capability key resolved for this token. Token verification
/// authenticates each carried root binding under that same key.
pub fn verify_aggregate_invocation_budget(
    token: &CapabilityToken,
    trusted_issuers: &[PublicKey],
    direct_root: Option<&CapabilityToken>,
) -> Result<Option<VerifiedAggregateInvocationBudget>> {
    let [issuer] = trusted_issuers else {
        return Err(violation("expected exactly one resolved capability issuer"));
    };
    if issuer.id() != token.issuer {
        return Err(violation("aggregate capability issuer is not trusted"));
    }
    if !token.verify_signature(issuer)? {
        return Err(Error::SignatureVerificationFailed);
    }
    if token.delegation_chain.is_empty() {
        if direct_root.is_some() {
            return Err(violation(
                "direct aggregate capability received unexpected root evidence",
            ));
        }
        return verify_direct(token, issuer);
    }

    validate_delegation_chain(
        &token.delegation_chain,
        None,
        &token.issuer,
        token.keys.as_ref(),
    )?;
    let root = direct_root.ok_or_else(|| {
        violation("delegated capability requires an authenticated direct-root token")
    })?;
    verify_descendant(token, root, issuer)
}

pub(crate) fn validate_direct_family_binding(token: &CapabilityTokenBody) -> Result<()> {
    let Some(budget) = token.aggregate_invocation_budget.as_ref() else {
        return Ok(());
    };
    if !token.delegation_chain.is_empty()
        || budget.scope != AggregateInvocationScope::DelegationFamily
    {
        return Ok(());
    }
    let binding = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| violation("delegation-family aggregate budget requires a root binding"))?;
    validate_binding_matches_root(binding, token, budget.max_invocations)
}

pub(crate) fn validate_aggregate_budget_shape(
    scope: &ChioScope,
    budget: Option<&AggregateInvocationBudget>,
) -> Result<()> {
    let Some(budget) = budget else {
        return Ok(());
    };
    validate_aggregate_scope(scope)?;
    match budget.scope {
        AggregateInvocationScope::Capability => {
            if budget.root_binding.is_some() {
                return Err(violation(
                    "capability-scoped aggregate budget must not carry a root binding",
                ));
            }
            if scope.authorizes_delegation() {
                return Err(violation(
                    "capability-scoped aggregate budget cannot authorize delegation",
                ));
            }
        }
        AggregateInvocationScope::DelegationFamily => {
            let binding = budget.root_binding.as_ref().ok_or_else(|| {
                violation("delegation-family aggregate budget requires a root binding")
            })?;
            binding.body.validate_schema()?;
        }
    }
    Ok(())
}

fn verify_direct(
    token: &CapabilityToken,
    issuer: &PublicKey,
) -> Result<Option<VerifiedAggregateInvocationBudget>> {
    validate_aggregate_budget_shape(&token.scope, token.aggregate_invocation_budget.as_ref())?;
    if issuer.id() != token.issuer {
        return Err(violation("aggregate capability root issuer is not trusted"));
    }
    validate_parent_declarations(token)?;
    let Some(budget) = token.aggregate_invocation_budget.as_ref() else {
        return Ok(None);
    };
    match budget.scope {
        AggregateInvocationScope::Capability => Ok(Some(VerifiedAggregateInvocationBudget {
            scope: budget.scope,
            owner_id: token.id.clone(),
            max_invocations: budget.max_invocations,
            root_binding_digest: None,
        })),
        AggregateInvocationScope::DelegationFamily => {
            let binding = budget.root_binding.as_ref().ok_or_else(|| {
                violation("delegation-family aggregate budget requires a root binding")
            })?;
            validate_binding_matches_root(binding, &token.body(), budget.max_invocations)?;
            Ok(Some(VerifiedAggregateInvocationBudget {
                scope: budget.scope,
                owner_id: binding.family_owner_id()?,
                max_invocations: budget.max_invocations,
                root_binding_digest: Some(binding.digest()?),
            }))
        }
    }
}

fn verify_descendant(
    token: &CapabilityToken,
    root: &CapabilityToken,
    issuer: &PublicKey,
) -> Result<Option<VerifiedAggregateInvocationBudget>> {
    if !root.delegation_chain.is_empty() {
        return Err(violation(
            "aggregate budget root evidence is not a direct token",
        ));
    }
    if issuer.id() != root.issuer {
        return Err(violation("aggregate capability root issuer is not trusted"));
    }
    if !root.verify_signature(issuer)? {
        return Err(Error::SignatureVerificationFailed);
    }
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
    let root_scope_hash = scope_hash(&root.scope)?;
    if first.scope_hash != root_scope_hash {
        return Err(violation(
            "first delegation link scope hash does not match the authenticated root token",
        ));
    }
    // A valid subset witness can name a different parent from the signed
    // predecessor. Bind it even when this verifier will return no budget.
    if token.attenuation_proof.is_some() {
        token.validate_chain_binding(&root_scope_hash)?;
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

    let verified_root = verify_direct(root, issuer)?;
    if token.delegation_chain.len() > 1
        && (verified_root.is_some()
            || token.aggregate_invocation_budget.is_some()
            || chain_marker(token).is_some())
    {
        return Err(violation(
            "multi-hop aggregate family delegation requires per-hop signed child-scope witnesses",
        ));
    }
    let projection = match verified_root {
        None => {
            if token.aggregate_invocation_budget.is_some() || chain_marker(token).is_some() {
                return Err(violation(
                    "delegated capability created an aggregate family below an unbound root",
                ));
            }
            if token.expires_at > root.expires_at {
                return Err(violation(
                    "delegated capability expires after its authenticated root",
                ));
            }
            // Without an aggregate budget, either scope may carry cumulative
            // bindings. Authenticate both copies before comparing their bodies.
            validate_delegable_scope(&root.scope, &token.scope, issuer)?;
            None
        }
        Some(root_budget) if root_budget.scope == AggregateInvocationScope::Capability => {
            return Err(violation(
                "capability-scoped aggregate budget cannot be delegated",
            ));
        }
        Some(root_budget) => {
            let root_budget_wire = root.aggregate_invocation_budget.as_ref().ok_or_else(|| {
                violation("verified aggregate root projection has no signed budget")
            })?;
            let child_budget = token.aggregate_invocation_budget.as_ref().ok_or_else(|| {
                violation("delegated capability omitted its family aggregate budget")
            })?;
            let root_binding = root_budget_wire.root_binding.as_ref().ok_or_else(|| {
                violation("verified aggregate root projection has no root binding")
            })?;
            let child_binding = child_budget.root_binding.as_ref().ok_or_else(|| {
                violation("delegation-family aggregate budget requires a root binding")
            })?;
            // Each token's verify_signature authenticated its own binding under
            // the pinned issuer. Hedged signatures can differ for the same body.
            if child_budget.scope != AggregateInvocationScope::DelegationFamily
                || child_budget.max_invocations != root_budget.max_invocations
                || child_binding.body != root_binding.body
            {
                return Err(violation(
                    "delegated capability changed its family aggregate budget",
                ));
            }
            if token.expires_at > root.expires_at {
                return Err(violation(
                    "delegated capability expires after its aggregate budget root",
                ));
            }
            validate_delegable_attenuation(&root.scope, &token.scope)?;
            validate_binding_matches_root(
                child_binding,
                &root.body(),
                child_budget.max_invocations,
            )?;
            let marker = child_binding.delegation_marker()?;
            for link in &token.delegation_chain {
                if link.aggregate_budget.as_ref() != Some(&marker) {
                    return Err(violation(
                        "delegation link changed or omitted the aggregate budget marker",
                    ));
                }
            }
            if let Some(proof) = token.attenuation_proof.as_ref() {
                if proof.normalized_subset_proof.aggregate_budget.as_ref() != Some(&marker) {
                    return Err(violation(
                        "attenuation witness changed or omitted the aggregate budget marker",
                    ));
                }
            }
            Some(root_budget)
        }
    };
    // Only a single signed hop establishes that this root is the leaf's
    // immediate parent. The delegator and issuer can declare different bounds.
    if let [link] = token.delegation_chain.as_slice() {
        validate_first_hop_declarations(root, &token.scope, token.expires_at, &link.attenuations)?;
        if let Some(steps) = token.scope_attenuations.as_deref() {
            validate_first_hop_declarations(root, &token.scope, token.expires_at, steps)?;
        }
    }
    Ok(projection)
}

fn validate_binding_matches_root(
    binding: &AggregateBudgetRootBinding,
    root: &CapabilityTokenBody,
    max_invocations: u32,
) -> Result<()> {
    binding.body.validate_schema()?;
    if binding.body != root_binding_body(root, max_invocations)? {
        return Err(violation(
            "aggregate budget root binding does not match the direct root token",
        ));
    }
    Ok(())
}

fn root_binding_body(
    body: &CapabilityTokenBody,
    max_invocations: u32,
) -> Result<AggregateBudgetRootBindingBody> {
    if !body.delegation_chain.is_empty() {
        return Err(violation(
            "aggregate family root must have an empty delegation chain",
        ));
    }
    Ok(AggregateBudgetRootBindingBody {
        schema: AGGREGATE_BUDGET_ROOT_SCHEMA.to_string(),
        root_capability_id: body.id.clone(),
        root_capability_hash: root_commitment_hash_from_body(body, max_invocations)?,
        root_issuer: body.issuer,
        root_subject: body.subject,
        max_invocations,
        root_expires_at: body.expires_at,
        root_scope_hash: scope_hash(&body.scope)?,
    })
}

fn root_commitment_hash_from_body(
    body: &CapabilityTokenBody,
    max_invocations: u32,
) -> Result<String> {
    root_commitment_hash_parts(
        &body.id,
        &body.issuer,
        &body.subject,
        &body.scope,
        body.issued_at,
        body.expires_at,
        max_invocations,
    )
}

fn root_commitment_hash_parts(
    id: &str,
    issuer: &KeyId,
    subject: &KeyId,
    scope: &ChioScope,
    issued_at: u64,
    expires_at: u64,
    max_invocations: u32,
) -> Result<String> {
    let commitment = AggregateBudgetRootCommitment {
        root_capability_id: id.to_string(),
        root_issuer: *issuer,
        root_subject: *subject,
        root_scope_hash: scope_hash(scope)?,
        root_issued_at: issued_at,
        root_expires_at: expires_at,
        aggregate_scope: AggregateInvocationScope::DelegationFamily,
        max_invocations,
    };
    domain_hash(ROOT_COMMITMENT_DOMAIN, &commitment)
}

fn chain_marker(token: &CapabilityToken) -> Option<&AggregateBudgetDelegationMarker> {
    token
        .delegation_chain
        .iter()
        .find_map(|link| link.aggregate_budget.as_ref())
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
