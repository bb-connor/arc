use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize};

use crate::canonical::{canonical_json_bytes, JsonObject};
use crate::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapped, wrapped_verdict, AuthorityRole,
    KeyId, KeySet, PublicKey, RoleSigner, Signature, Signer,
};
use crate::error::{Error, Result};
use crate::schema_binding::ensure_schema_matches;

use super::aggregate_invocation::{
    build_family_root_binding, validate_aggregate_budget_shape, validate_direct_family_binding,
    verify_aggregate_binding, AggregateInvocationBudget, AggregateInvocationScope,
};
use super::attenuation::{
    scope_hash, validate_attenuation_proof, validate_delegable_attenuation,
    validate_delegation_chain, validate_delegation_keys, validate_first_hop_declarations,
    validate_linked_scope, validate_steps_reflected_in_child, verified_witness_parent, Attenuation,
    AttenuationProof, AttenuationWitness, DelegationLink, DelegationParent, ScopeHash,
};
use super::caveat::{CapabilitySecurityBinding, Caveat, CaveatKind};
use super::cumulative_approval::{
    bind_family_roots, cumulative_approval_delegation_marker, validate_cumulative_approval_body,
    validate_cumulative_approval_token, validate_first_hop_issuance,
    verify_cumulative_approval_bindings,
};
use super::features::{self, CapabilityNegotiation};
use super::scope::ChioScope;
use super::validation::validate_budget_share_bps;

/// The capability-token schema.
pub const CHIO_CAPABILITY_SCHEMA: &str = "chio.capability.v1";

fn is_none_or_empty<T>(value: &Option<Vec<T>>) -> bool {
    value.as_ref().is_none_or(Vec::is_empty)
}

fn is_none_or_empty_attenuation_proof(value: &Option<AttenuationProof>) -> bool {
    value.is_none()
}

fn validate_cumulative_approval_projections(
    scope: &ChioScope,
    delegation_chain: &[DelegationLink],
    witness: Option<&AttenuationWitness>,
) -> Result<()> {
    let expected = cumulative_approval_delegation_marker(scope)?;
    let mut previous = None;
    for link in delegation_chain {
        if let Some(marker) = link.cumulative_approval.as_ref() {
            marker.validate()?;
        }
        if let Some(previous_marker) = previous {
            match (previous_marker, link.cumulative_approval.as_ref()) {
                (Some(parent), Some(child)) if !child.is_subset_of(parent) => {
                    return Err(Error::AttenuationViolation {
                        reason: "delegation chain created or mutated a cumulative approval marker"
                            .to_string(),
                    });
                }
                (None, Some(_)) => {
                    return Err(Error::AttenuationViolation {
                        reason: "delegation chain created a cumulative approval marker below an unbound hop"
                            .to_string(),
                    });
                }
                _ => {}
            }
        }
        previous = Some(link.cumulative_approval.as_ref());
    }
    if delegation_chain
        .last()
        .is_some_and(|link| link.cumulative_approval != expected)
    {
        return Err(Error::AttenuationViolation {
            reason: "final delegation link changed or omitted cumulative approval markers"
                .to_string(),
        });
    }
    if let Some(witness) = witness {
        if witness.cumulative_approval != expected {
            return Err(Error::AttenuationViolation {
                reason: "attenuation witness changed or omitted cumulative approval markers"
                    .to_string(),
            });
        }
        if delegation_chain
            .last()
            .is_some_and(|link| link.cumulative_approval != witness.cumulative_approval)
        {
            return Err(Error::AttenuationViolation {
                reason:
                    "attenuation witness cumulative approval markers do not match the signed link"
                        .to_string(),
            });
        }
    }
    Ok(())
}

/// A Chio capability token. Scoped, time-bounded, cryptographically signed.
///
/// The `signature` covers the signing wrapper over the canonical
/// [`CapabilityTokenSigningBody`] under `chio.capability.v1`. Verification
/// requires an independently resolved Capability issuer key. The unsigned
/// delegator table supplies no issuer authority.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityToken {
    /// Versioned signed-artifact schema. Must equal `chio.capability.v1`.
    pub schema: String,
    /// Unique token ID (UUIDv7 recommended, used for revocation).
    pub id: String,
    /// Capability Authority (or delegating agent) that issued this token.
    pub issuer: KeyId,
    /// Agent this capability is bound to (DPoP sender constraint).
    pub subject: KeyId,
    /// What this token authorizes.
    pub scope: ChioScope,
    /// Unix timestamp (seconds) when the token was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) when the token expires.
    pub expires_at: u64,
    /// Ordered list of delegation links from the root CA to this token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegation_chain: Vec<DelegationLink>,
    /// Optional invocation ceiling shared by this capability or its delegation family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_invocation_budget: Option<AggregateInvocationBudget>,
    /// Typed caveats. Empty tokens omit this on the wire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<Caveat>,
    /// High-level attenuation request exposed on attenuated tokens.
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub scope_attenuations: Option<Vec<Attenuation>>,
    /// Wire witness proving child-scope attenuation.
    #[serde(default, skip_serializing_if = "is_none_or_empty_attenuation_proof")]
    pub attenuation_proof: Option<AttenuationProof>,
    /// Fixed-point sub-agent budget share in basis points. Values above
    /// 10000 are rejected by validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_share_bps: Option<u16>,
    /// Signature over the wrapped signing body.
    pub signature: Signature,
    /// Unsigned key material for the distinct delegators, absent on direct tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<KeySet>,
}

/// The issuer-authored core of a capability token. It is not a signing input
/// on its own: [`CapabilityTokenSigningBody`] wraps it with the schema and the
/// attenuation members.
///
/// No signing algorithm is included: Chio has one signature suite.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityTokenBody {
    pub id: String,
    pub issuer: KeyId,
    pub subject: KeyId,
    pub scope: ChioScope,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegation_chain: Vec<DelegationLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_invocation_budget: Option<AggregateInvocationBudget>,
}

// Omission is the only spelling of an absent optional field. Deserialize
// present members directly so explicit null cannot turn into absence.
fn present<'de, D, T>(deserializer: D) -> core::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for CapabilityToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        // No flattening or intermediate JSON value: duplicate members must
        // reach the record and KeySet visitors intact.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema: String,
            id: String,
            issuer: KeyId,
            subject: KeyId,
            scope: JsonObject<ChioScope>,
            issued_at: u64,
            expires_at: u64,
            #[serde(default)]
            delegation_chain: Vec<DelegationLink>,
            #[serde(default, deserialize_with = "present")]
            aggregate_invocation_budget: Option<JsonObject<AggregateInvocationBudget>>,
            #[serde(default)]
            caveats: Vec<JsonObject<Caveat>>,
            #[serde(default, deserialize_with = "present")]
            scope_attenuations: Option<Vec<JsonObject<Attenuation>>>,
            #[serde(default, deserialize_with = "present")]
            attenuation_proof: Option<JsonObject<AttenuationProof>>,
            #[serde(default, deserialize_with = "present")]
            budget_share_bps: Option<u16>,
            signature: Signature,
            #[serde(default, deserialize_with = "present")]
            keys: Option<KeySet>,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        ensure_schema_matches(&wire.schema, CHIO_CAPABILITY_SCHEMA, "capability token")
            .map_err(serde::de::Error::custom)?;
        validate_delegation_keys(&wire.delegation_chain, &wire.issuer, wire.keys.as_ref())
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            schema: wire.schema,
            id: wire.id,
            issuer: wire.issuer,
            subject: wire.subject,
            scope: wire.scope.0,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            delegation_chain: wire.delegation_chain,
            aggregate_invocation_budget: wire.aggregate_invocation_budget.map(|value| value.0),
            caveats: wire.caveats.into_iter().map(|value| value.0).collect(),
            scope_attenuations: wire
                .scope_attenuations
                .map(|items| items.into_iter().map(|value| value.0).collect()),
            attenuation_proof: wire.attenuation_proof.map(|value| value.0),
            budget_share_bps: wire.budget_share_bps,
            signature: wire.signature,
            keys: wire.keys,
        })
    }
}

impl<'de> Deserialize<'de> for CapabilityTokenBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            id: String,
            issuer: KeyId,
            subject: KeyId,
            scope: JsonObject<ChioScope>,
            issued_at: u64,
            expires_at: u64,
            #[serde(default)]
            delegation_chain: Vec<DelegationLink>,
            #[serde(default, deserialize_with = "present")]
            aggregate_invocation_budget: Option<JsonObject<AggregateInvocationBudget>>,
        }

        let JsonObject(wire) = JsonObject::<Wire>::deserialize(deserializer)?;
        Ok(Self {
            id: wire.id,
            issuer: wire.issuer,
            subject: wire.subject,
            scope: wire.scope.0,
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            delegation_chain: wire.delegation_chain,
            aggregate_invocation_budget: wire.aggregate_invocation_budget.map(|value| value.0),
        })
    }
}

/// The capability-token signing input.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityTokenSigningBody {
    pub schema: String,
    #[serde(flatten)]
    pub body: CapabilityTokenBody,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<Caveat>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub scope_attenuations: Option<Vec<Attenuation>>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_attenuation_proof")]
    pub attenuation_proof: Option<AttenuationProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_share_bps: Option<u16>,
}

/// Attenuated capability signing input with attenuation and caveat fields.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityTokenAttenuationBody {
    #[serde(flatten)]
    pub body: CapabilityTokenBody,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<Caveat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_attenuations: Vec<Attenuation>,
    pub attenuation_proof: AttenuationProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_share_bps: Option<u16>,
}

// Only the cumulative first-hop constructor supplies a parent. Ordinary
// issuance cannot opt out of its proof or pass-through checks.
#[derive(Clone, Copy)]
enum Issuance<'a> {
    Ordinary,
    CumulativeDescendant(DelegationParent<'a>),
}

impl CapabilityTokenSigningBody {
    // Use the same structural checks before signing and after decoding.
    fn validate_schema(&self, keys: Option<&KeySet>) -> Result<()> {
        self.validate_schema_and_proof(keys).map(|_| ())
    }

    fn validate_schema_and_proof(
        &self,
        keys: Option<&KeySet>,
    ) -> Result<Option<(&AttenuationProof, ChioScope)>> {
        ensure_schema_matches(&self.schema, CHIO_CAPABILITY_SCHEMA, "capability token")?;
        validate_delegation_keys(&self.body.delegation_chain, &self.body.issuer, keys)?;
        validate_aggregate_budget_shape(
            &self.body.scope,
            self.body.aggregate_invocation_budget.as_ref(),
        )?;
        validate_cumulative_approval_token(&self.body)?;
        validate_cumulative_approval_projections(
            &self.body.scope,
            &self.body.delegation_chain,
            self.attenuation_proof
                .as_ref()
                .map(|proof| &proof.normalized_subset_proof),
        )?;
        if let Some(budget) = self.body.aggregate_invocation_budget.as_ref() {
            if budget.scope == AggregateInvocationScope::Capability
                && (self
                    .body
                    .delegation_chain
                    .iter()
                    .any(|link| link.aggregate_budget.is_some())
                    || self.attenuation_proof.as_ref().is_some_and(|proof| {
                        proof.normalized_subset_proof.aggregate_budget.is_some()
                    }))
            {
                return Err(Error::AttenuationViolation {
                    reason: "capability-scoped aggregate budget carries delegation-family evidence"
                        .to_string(),
                });
            }
            if let Some(binding) = budget.root_binding.as_ref() {
                if binding.body.max_invocations != budget.max_invocations {
                    return Err(Error::AttenuationViolation {
                        reason: "aggregate budget maximum does not match its root binding"
                            .to_string(),
                    });
                }
                let marker = binding.delegation_marker()?;
                if self
                    .body
                    .delegation_chain
                    .iter()
                    .any(|link| link.aggregate_budget.as_ref() != Some(&marker))
                {
                    return Err(Error::AttenuationViolation {
                        reason: "delegation chain changed or omitted the aggregate budget marker"
                            .to_string(),
                    });
                }
                if let Some(proof) = self.attenuation_proof.as_ref() {
                    if proof.normalized_subset_proof.aggregate_budget.as_ref() != Some(&marker) {
                        return Err(Error::AttenuationViolation {
                            reason:
                                "attenuation witness changed or omitted the aggregate budget marker"
                                    .to_string(),
                        });
                    }
                }
            }
        } else if self
            .body
            .delegation_chain
            .iter()
            .any(|link| link.aggregate_budget.is_some())
            || self
                .attenuation_proof
                .as_ref()
                .is_some_and(|proof| proof.normalized_subset_proof.aggregate_budget.is_some())
        {
            return Err(Error::AttenuationViolation {
                reason: "capability without a family budget carries aggregate delegation evidence"
                    .to_string(),
            });
        }
        validate_direct_family_binding(&self.body)?;
        let security_binding_count = self
            .caveats
            .iter()
            .filter(|caveat| caveat.kind == CaveatKind::BindSecurityContext)
            .count();
        if self
            .caveats
            .iter()
            .any(|caveat| caveat.kind != CaveatKind::BindSecurityContext)
            || security_binding_count > 1
        {
            return Err(Error::AttenuationViolation {
                reason: "only one enforced security-context capability caveat is accepted"
                    .to_string(),
            });
        }
        for caveat in &self.caveats {
            caveat.security_binding()?;
        }
        if self.attenuation_proof.is_none()
            && (!is_none_or_empty(&self.scope_attenuations) || self.budget_share_bps.is_some())
        {
            return Err(Error::AttenuationViolation {
                reason: "attenuated capability token must carry attenuation_proof".to_string(),
            });
        }
        if let Some(share) = self.budget_share_bps {
            validate_budget_share_bps(share)?;
        }
        if let Some(proof) = self.attenuation_proof.as_ref() {
            let child_hash = scope_hash(&self.body.scope)?;
            if proof.child_scope_hash != child_hash {
                return Err(Error::AttenuationViolation {
                    reason: "attenuation_proof child_scope_hash does not match token scope"
                        .to_string(),
                });
            }
            let parent = verified_witness_parent(
                &proof.parent_scope_hash,
                &proof.child_scope_hash,
                &proof.normalized_subset_proof,
            )?;
            return Ok(Some((proof, parent)));
        }
        Ok(None)
    }

    // These are local issuance checks. A signed hop does not establish the
    // authority of the upstream root or replace independent admission.
    fn validate_issuance(&self, keys: Option<&KeySet>, issuance: Issuance<'_>) -> Result<()> {
        let checked_proof = self.validate_schema_and_proof(keys)?;
        // Token declarations also apply to direct attenuated issuance.
        if let Some(steps) = &self.scope_attenuations {
            validate_steps_reflected_in_child(&self.body.scope, self.body.expires_at, steps)?;
        }
        let chain = &self.body.delegation_chain;
        if matches!(issuance, Issuance::CumulativeDescendant(_)) && chain.len() != 1 {
            return Err(Error::DelegationChainBroken {
                reason: "cumulative descendant issuance requires exactly one delegation link"
                    .into(),
            });
        }
        let Some(last) = chain.last() else {
            return Ok(());
        };
        validate_delegation_chain(chain, None, &self.body.issuer, keys)?;
        if last.delegatee != self.body.subject {
            return Err(Error::DelegationChainBroken {
                reason: "final delegatee does not match token subject".into(),
            });
        }
        if self.body.issued_at < last.timestamp {
            return Err(Error::DelegationChainBroken {
                reason: "token issuance precedes final delegation link".into(),
            });
        }
        if chain.len() > 1
            && (self.attenuation_proof.is_some()
                || chain.iter().any(|link| !link.attenuations.is_empty()))
        {
            return Err(Error::DelegationChainBroken {
                reason:
                    "multi-hop attenuated delegation chains require per-hop child-scope witnesses"
                        .into(),
            });
        }
        if let Issuance::CumulativeDescendant(parent) = issuance {
            validate_first_hop_issuance(&self.body, parent)?;
        }
        if let Some((proof, parent)) = checked_proof {
            validate_predecessor(proof, last)?;
            // The delegator and issuer can declare different reductions.
            // The child must honor both sets, including expiry bounds.
            validate_steps_reflected_in_child(
                &self.body.scope,
                self.body.expires_at,
                &last.attenuations,
            )?;
            validate_linked_scope(
                &parent,
                &self.body.scope,
                &last.attenuations,
                self.scope_attenuations.as_deref().unwrap_or_default(),
            )?;
        } else if matches!(issuance, Issuance::Ordinary) {
            // Without a witness or authenticated parent, every hop must be a plain pass-through. This
            // establishes local consistency only, never a trusted root.
            let leaf_hash = scope_hash(&self.body.scope)?;
            for (index, link) in chain.iter().enumerate() {
                if link.scope_hash != leaf_hash {
                    return Err(Error::DelegationChainBroken {
                        reason: format!(
                            "plain delegation link {index} does not match token scope hash"
                        ),
                    });
                }
                if !link.attenuations.is_empty() {
                    return Err(Error::DelegationChainBroken {
                        reason: format!("plain delegation link {index} declares attenuation steps"),
                    });
                }
            }
            // Every signed predecessor commits to this same scope. Check
            // coverage once, after preserving all hop-specific refusals.
            validate_delegable_attenuation(&self.body.scope, &self.body.scope)?;
        }
        Ok(())
    }
}

fn validate_id_and_window(id: &str, issued_at: u64, expires_at: u64) -> Result<()> {
    if id.is_empty() {
        return Err(Error::AttenuationViolation {
            reason: "capability id must not be empty".into(),
        });
    }
    if issued_at >= expires_at {
        return Err(Error::AttenuationViolation {
            reason: "capability issuance must precede expiry".into(),
        });
    }
    Ok(())
}

fn validate_predecessor(proof: &AttenuationProof, last: &DelegationLink) -> Result<()> {
    if proof.parent_scope_hash != last.scope_hash {
        return Err(Error::AttenuationViolation {
            reason: format!(
                "chain-binding violation: attenuation_proof.parent_scope_hash {} does not match last delegation link scope_hash {}",
                proof.parent_scope_hash, last.scope_hash
            ),
        });
    }
    Ok(())
}

impl CapabilityToken {
    /// Extract the issuer-authored core without envelope or attenuation fields.
    #[must_use]
    pub fn body(&self) -> CapabilityTokenBody {
        CapabilityTokenBody {
            id: self.id.clone(),
            issuer: self.issuer,
            subject: self.subject,
            scope: self.scope.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            delegation_chain: self.delegation_chain.clone(),
            aggregate_invocation_budget: self.aggregate_invocation_budget.clone(),
        }
    }

    /// Extract the signing input.
    #[must_use]
    pub fn signing_body(&self) -> CapabilityTokenSigningBody {
        CapabilityTokenSigningBody {
            schema: self.schema.clone(),
            body: self.body(),
            caveats: self.caveats.clone(),
            scope_attenuations: self.scope_attenuations.clone(),
            attenuation_proof: self.attenuation_proof.clone(),
            budget_share_bps: self.budget_share_bps,
        }
    }

    /// Check schema, delegation key coverage, budgets and witness structure.
    /// Signature checks require the external pin passed to [Self::verify_signature].
    pub fn validate_schema(&self) -> Result<()> {
        self.signing_body().validate_schema(self.keys.as_ref())
    }

    /// Enforce the local checks for an ordinary token, including each signed
    /// link and its grant coverage. Caller verifies the issuer separately.
    /// This does not establish an independent trust root for attenuation.
    pub fn validate_ordinary_delegation(&self) -> Result<()> {
        validate_id_and_window(&self.id, self.issued_at, self.expires_at)?;
        self.signing_body()
            .validate_issuance(self.keys.as_ref(), Issuance::Ordinary)
    }

    /// Check an ordinary token against an independently pinned issuer scope.
    ///
    /// Call after verifying the issuer signature. Replay the same link,
    /// declaration and grant checks as ordinary issuance, even for tokens
    /// signed outside the issuance API. Plain chains must preserve the exact
    /// pinned scope at every hop. Recursive narrowing and cumulative family
    /// transitions require separately authenticated parent evidence.
    pub fn validate_ordinary_scope(&self, trusted_scope_hash: &ScopeHash) -> Result<()> {
        self.validate_ordinary_delegation()?;
        if self.requires_chain_binding() {
            if let Some(first) = self.delegation_chain.first() {
                if &first.scope_hash != trusted_scope_hash {
                    return Err(Error::DelegationChainBroken {
                        reason: "delegation chain link 0 scope_hash does not match trust root scope hash".into(),
                    });
                }
            }
            self.validate_chain_binding(trusted_scope_hash)
        } else if &scope_hash(&self.scope)? != trusted_scope_hash {
            Err(Error::AttenuationViolation {
                reason: "plain capability scope differs from the pinned issuer scope".into(),
            })
        } else {
            Ok(())
        }
    }

    /// Check the reductions declared by both signers on one authenticated hop.
    ///
    /// The verifier must independently authenticate the two tokens and link,
    /// bind their identities and scopes, and check grant coverage and time.
    /// Apply this at each transition when a complete signed lineage is available.
    pub fn validate_hop_declarations(&self, parent: &CapabilityToken) -> Result<()> {
        let link = self
            .delegation_chain
            .last()
            .ok_or_else(|| Error::DelegationChainBroken {
                reason: "a signed transition requires a delegation link".into(),
            })?;
        validate_first_hop_declarations(parent, &self.scope, self.expires_at, &link.attenuations)?;
        if let Some(steps) = &self.scope_attenuations {
            validate_first_hop_declarations(parent, &self.scope, self.expires_at, steps)?;
        }
        Ok(())
    }

    /// Delegation chain-binding check.
    ///
    /// Closes the P0 soundness bug where `attenuation_proof.parent_scope_hash`
    /// was unbound from the issuer's actual upstream parent capability. An
    /// issuer with true authority `scope_X` can no longer mint a token
    /// claiming `parent_scope = scope_BIGGER` and have the verifier accept
    /// it: this check requires `parent_scope_hash` to equal either
    ///
    /// - `trust_root_scope_hash` (when the chain is empty: a direct issue
    ///   from the trust-root authority binds the witness to the
    ///   verifier-known authority hash); or
    /// - `delegation_chain.last().scope_hash` (when delegation has
    ///   occurred: the witness must bind to the immediate predecessor's
    ///   authorized scope, which is itself signed by the predecessor's
    ///   key as part of the chain).
    ///
    /// Combined with [`validate_delegation_chain_with_trust_root`], this
    /// closes the chain-binding gap: there is no longer a way to inflate
    /// `parent_scope` and supply a "looks plausible but is unsound"
    /// witness that the verifier accepts.
    ///
    /// Direct non-attenuated tokens omit `attenuation_proof`, so this check
    /// is a no-op for those tokens.
    pub fn validate_chain_binding(&self, trust_root_scope_hash: &ScopeHash) -> Result<()> {
        let Some(proof) = self.attenuation_proof.as_ref() else {
            if self.requires_chain_binding() {
                return Err(Error::AttenuationViolation {
                    reason: "chain-binding violation: attenuated capability token must carry attenuation_proof".to_string(),
                });
            }
            return Ok(());
        };

        if self.delegation_chain.is_empty() {
            if &proof.parent_scope_hash != trust_root_scope_hash {
                return Err(Error::AttenuationViolation {
                    reason: format!(
                        "chain-binding violation: attenuation_proof.parent_scope_hash {} does not match trust-root scope hash {} for direct-issue token",
                        proof.parent_scope_hash, trust_root_scope_hash
                    ),
                });
            }
        } else {
            // Delegated token: bind parent_scope_hash to the predecessor's
            // signed scope_hash.
            let last = self
                .delegation_chain
                .last()
                .ok_or_else(|| Error::AttenuationViolation {
                    reason: "delegation chain unexpectedly empty after non-empty check".to_string(),
                })?;
            validate_predecessor(proof, last)?;
        }
        Ok(())
    }

    /// Whether the token's shape requires the chain-binding rule to fire.
    ///
    /// Chain binding closes the P0 soundness gap where an issuer could mint
    /// an attenuated token claiming `parent_scope = scope_BIGGER` and
    /// supply an internally consistent witness. The rule binds
    /// `attenuation_proof.parent_scope_hash` to either the trust-root scope
    /// hash (direct issue) or `delegation_chain.last().scope_hash` (delegated
    /// chain). The rule is therefore meaningful only when the token actually
    /// introduces narrowing relative to its parent: an explicit
    /// `attenuation_proof`, non-empty `scope_attenuations`, or a
    /// `budget_share_bps` value that narrows the parent budget.
    ///
    /// A non-empty `delegation_chain` by itself is NOT a trigger: each
    /// `DelegationLink` carries its own signature (`DelegationLink.signature`),
    /// the leaf token is signed by its issuer, and signature/connectivity
    /// invariants over the chain are enforced by
    /// [`validate_delegation_chain`]. A plain pass-through delegation that
    /// introduces no new attenuation has nothing to bind against the parent
    /// scope, so requiring `attenuation_proof` would render every plain
    /// delegated token unverifiable while adding no soundness.
    #[must_use]
    pub fn requires_chain_binding(&self) -> bool {
        self.attenuation_proof.is_some()
            || self
                .scope_attenuations
                .as_ref()
                .is_some_and(|items| !items.is_empty())
            || self.budget_share_bps.is_some()
    }

    pub fn validate_chain_binding_with_features(
        &self,
        trust_root_scope_hash: &ScopeHash,
        negotiated: &CapabilityNegotiation,
    ) -> Result<()> {
        let enabled = negotiated
            .features
            .get(features::DELEGATION_CHAIN_BINDING)
            .copied()
            .unwrap_or(true);
        if !enabled && self.requires_chain_binding() {
            return Err(Error::AttenuationViolation {
                reason: "delegation_chain_binding is disabled; attenuated tokens are rejected"
                    .to_string(),
            });
        }
        self.validate_chain_binding(trust_root_scope_hash)
    }

    /// Return the single validated security binding carried by this token.
    pub fn security_binding(&self) -> Result<Option<CapabilitySecurityBinding>> {
        let mut binding = None;
        for caveat in &self.caveats {
            if let Some(candidate) = caveat.security_binding()? {
                if binding.replace(candidate).is_some() {
                    return Err(Error::AttenuationViolation {
                        reason: "capability carries multiple security-context bindings".to_string(),
                    });
                }
            }
        }
        Ok(binding)
    }

    // Validate the unsigned table and bind the expected identity before
    // issuing either the token or any family root signatures.
    fn issuance_key(
        body: &CapabilityTokenBody,
        keys: Option<&KeySet>,
        signer: &RoleSigner,
    ) -> Result<PublicKey> {
        ensure_schema_role(CHIO_CAPABILITY_SCHEMA, signer.role())?;
        validate_delegation_keys(&body.delegation_chain, &body.issuer, keys)?;
        validate_id_and_window(&body.id, body.issued_at, body.expires_at)?;
        let key = signer.public_key()?;
        if key.id() != body.issuer {
            return Err(Error::SignerKeyMismatch);
        }
        Ok(key)
    }

    fn issue(
        signing_body: CapabilityTokenSigningBody,
        keys: Option<KeySet>,
        signer: &RoleSigner,
        expected: &PublicKey,
        issuance: Issuance<'_>,
    ) -> Result<Self> {
        if let Issuance::CumulativeDescendant(parent) = issuance {
            crate::crypto::ensure_pinned_signer(expected, parent.issuer_key)?;
        }
        verify_aggregate_binding(
            signing_body.body.aggregate_invocation_budget.as_ref(),
            expected,
        )?;
        verify_cumulative_approval_bindings(&signing_body.body.scope, expected)?;
        signing_body.validate_issuance(keys.as_ref(), issuance)?;
        let (outcome, _) =
            sign_wrapped_for_identity(signer, expected, CHIO_CAPABILITY_SCHEMA, &signing_body)?;
        let body = signing_body.body;
        Ok(Self {
            schema: signing_body.schema,
            id: body.id,
            issuer: body.issuer,
            subject: body.subject,
            scope: body.scope,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            delegation_chain: body.delegation_chain,
            aggregate_invocation_budget: body.aggregate_invocation_budget,
            caveats: signing_body.caveats,
            scope_attenuations: signing_body.scope_attenuations,
            attenuation_proof: signing_body.attenuation_proof,
            budget_share_bps: signing_body.budget_share_bps,
            signature: outcome.signature,
            keys,
        })
    }

    /// Sign a direct token with an attenuation proof.
    pub fn sign_attenuated(
        body: CapabilityTokenAttenuationBody,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issue_attenuated(body, None, signer)
    }

    /// Sign a delegated token with an attenuation proof and its exact unsigned delegator table.
    pub fn sign_attenuated_with_keys(
        body: CapabilityTokenAttenuationBody,
        keys: KeySet,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issue_attenuated(body, Some(keys), signer)
    }

    fn issue_attenuated(
        mut body: CapabilityTokenAttenuationBody,
        keys: Option<KeySet>,
        signer: &RoleSigner,
    ) -> Result<Self> {
        let expected = Self::issuance_key(&body.body, keys.as_ref(), signer)?;
        if !body.caveats.is_empty() {
            return Err(Error::AttenuationViolation {
                reason:
                    "capability caveats are not enforced by admission and are rejected fail-closed"
                        .to_string(),
            });
        }
        let child_hash = scope_hash(&body.body.scope)?;
        if body.attenuation_proof.child_scope_hash != child_hash {
            return Err(Error::AttenuationViolation {
                reason: "attenuation_proof child_scope_hash does not match token scope".to_string(),
            });
        }
        validate_attenuation_proof(
            &body.attenuation_proof.parent_scope_hash,
            &body.attenuation_proof.child_scope_hash,
            &body.attenuation_proof.normalized_subset_proof,
        )?;
        if let Some(share) = body.budget_share_bps {
            validate_budget_share_bps(share)?;
        }
        validate_aggregate_budget_shape(
            &body.body.scope,
            body.body.aggregate_invocation_budget.as_ref(),
        )?;
        validate_cumulative_approval_body(&body.body)?;
        validate_cumulative_approval_projections(
            &body.body.scope,
            &body.body.delegation_chain,
            Some(&body.attenuation_proof.normalized_subset_proof),
        )?;
        let aggregate_marker = body
            .body
            .aggregate_invocation_budget
            .as_ref()
            .and_then(|budget| budget.root_binding.as_ref())
            .map(|binding| binding.delegation_marker())
            .transpose()?;
        if let Some(marker) = aggregate_marker.as_ref() {
            if body
                .body
                .delegation_chain
                .iter()
                .any(|link| link.aggregate_budget.as_ref() != Some(marker))
            {
                return Err(Error::AttenuationViolation {
                    reason: "delegation chain changed or omitted the aggregate budget marker"
                        .to_string(),
                });
            }
            body.attenuation_proof
                .normalized_subset_proof
                .aggregate_budget = Some(marker.clone());
        } else if body
            .body
            .delegation_chain
            .iter()
            .any(|link| link.aggregate_budget.is_some())
            || body
                .attenuation_proof
                .normalized_subset_proof
                .aggregate_budget
                .is_some()
        {
            return Err(Error::AttenuationViolation {
                reason: "capability without a family budget carries aggregate delegation evidence"
                    .to_string(),
            });
        }
        let signing_body = CapabilityTokenSigningBody {
            schema: CHIO_CAPABILITY_SCHEMA.to_string(),
            body: body.body,
            caveats: body.caveats,
            scope_attenuations: Some(body.scope_attenuations),
            attenuation_proof: Some(body.attenuation_proof),
            budget_share_bps: body.budget_share_bps,
        };
        Self::issue(signing_body, keys, signer, &expected, Issuance::Ordinary)
    }

    /// Sign a directly issued capability.
    pub fn sign(body: CapabilityTokenBody, signer: &RoleSigner) -> Result<Self> {
        Self::issue_plain(body, None, None, signer, Issuance::Ordinary)
    }

    /// Sign a delegated token with the exact unsigned key set of its delegators.
    pub fn sign_with_keys(
        body: CapabilityTokenBody,
        keys: KeySet,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issue_plain(body, Some(keys), None, signer, Issuance::Ordinary)
    }

    /// Sign a first-hop cumulative approval descendant after authenticating
    /// its direct parent. The parent issuer key and authorized scope hash
    /// must come from independent Capability policy. The parent evidence is
    /// used only at issuance and must be checked separately at admission.
    pub fn sign_cumulative_descendant(
        body: CapabilityTokenBody,
        keys: KeySet,
        parent: DelegationParent<'_>,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issue_plain(
            body,
            Some(keys),
            None,
            signer,
            Issuance::CumulativeDescendant(parent),
        )
    }

    /// Sign a directly issued capability with one enforced workload/session
    /// security binding, and atomically validate its signing identity.
    pub fn sign_with_security_binding(
        body: CapabilityTokenBody,
        binding: CapabilitySecurityBinding,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issue_plain(body, None, Some(binding), signer, Issuance::Ordinary)
    }

    fn issue_plain(
        body: CapabilityTokenBody,
        keys: Option<KeySet>,
        binding: Option<CapabilitySecurityBinding>,
        signer: &RoleSigner,
        issuance: Issuance<'_>,
    ) -> Result<Self> {
        let expected = Self::issuance_key(&body, keys.as_ref(), signer)?;
        validate_aggregate_budget_shape(&body.scope, body.aggregate_invocation_budget.as_ref())?;
        validate_cumulative_approval_body(&body)?;
        let caveats = match binding {
            Some(binding) => vec![Caveat::bind_security_context(&binding)?],
            None => Vec::new(),
        };
        let signing_body = CapabilityTokenSigningBody {
            schema: CHIO_CAPABILITY_SCHEMA.to_string(),
            body,
            caveats,
            scope_attenuations: None,
            attenuation_proof: None,
            budget_share_bps: None,
        };
        Self::issue(signing_body, keys, signer, &expected, issuance)
    }

    /// Issue a direct delegation-family aggregate root with a CA-authenticated binding.
    pub fn sign_aggregate_family_root(
        mut body: CapabilityTokenBody,
        max_invocations: u32,
        signer: &RoleSigner,
    ) -> Result<Self> {
        if !body.delegation_chain.is_empty() || body.aggregate_invocation_budget.is_some() {
            return Err(Error::AttenuationViolation {
                reason: "aggregate family-root issuance requires an unbound direct token body"
                    .to_string(),
            });
        }
        Self::issuance_key(&body, None, signer)?;
        canonical_json_bytes(&body)?;
        let root_binding = build_family_root_binding(&body, max_invocations, signer)?;
        body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
            scope: AggregateInvocationScope::DelegationFamily,
            max_invocations,
            root_binding: Some(root_binding),
        });
        Self::sign(body, signer)
    }

    /// Issue a direct cumulative-approval family root with CA-authenticated bindings.
    pub fn sign_cumulative_approval_family_root(
        body: CapabilityTokenBody,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::sign_cumulative_approval_family_root_at_epoch(body, 0, signer)
    }

    /// Issue a direct cumulative-approval family root at a named signer key epoch.
    pub fn sign_cumulative_approval_family_root_at_epoch(
        mut body: CapabilityTokenBody,
        signer_key_epoch: u64,
        signer: &RoleSigner,
    ) -> Result<Self> {
        Self::issuance_key(&body, None, signer)?;
        validate_aggregate_budget_shape(&body.scope, body.aggregate_invocation_budget.as_ref())?;
        canonical_json_bytes(&body)?;
        bind_family_roots(&mut body, signer_key_epoch, signer)?;
        Self::sign(body, signer)
    }

    /// Verify the token and family root signatures with an independently
    /// resolved Capability issuer key. The delegator table is checked for
    /// exact coverage only. Link signatures and lineage require separate
    /// delegation verification.
    pub fn verify_signature(&self, pinned: &PublicKey) -> Result<bool> {
        ensure_schema_role(CHIO_CAPABILITY_SCHEMA, AuthorityRole::Capability)?;
        if self.issuer != pinned.id() {
            return Err(Error::SignerKeyMismatch);
        }
        let signing_body = self.signing_body();
        signing_body.validate_schema(self.keys.as_ref())?;
        verify_aggregate_binding(self.aggregate_invocation_budget.as_ref(), pinned)?;
        verify_cumulative_approval_bindings(&self.scope, pinned)?;
        let valid = wrapped_verdict(verify_wrapped(
            pinned,
            CHIO_CAPABILITY_SCHEMA,
            &signing_body,
            &self.signature,
        ))?;
        // Never let a skew allowance turn an empty signed interval into a
        // usable one. Report malformed fields only after authentication.
        if valid {
            validate_id_and_window(&self.id, self.issued_at, self.expires_at)?;
        }
        Ok(valid)
    }

    /// Verify the signature AND enforce the validity window in one pass.
    ///
    /// This is the sanctioned entry point when a verifier also needs
    /// freshness: it fails closed on expiry / not-yet-valid tokens, which
    /// the bare [`CapabilityToken::verify_signature`] does not check. A clock
    /// is threaded explicitly via `now` (unix seconds) so there is no hidden
    /// wall-clock read in this pure check.
    ///
    /// Ordering is deliberate and fail-closed: the cryptographic signature is
    /// checked FIRST. A token with an invalid (or forged) signature is
    /// rejected before the time window is consulted, so an attacker cannot use
    /// the error variant to distinguish "expired" from "never validly signed".
    ///
    /// Returns `Ok(true)` only when the signature verifies and `now` is within
    /// `[issued_at, expires_at)`. Returns `Ok(false)` when the signature does
    /// not verify. Returns [`Error::CapabilityNotYetValid`] /
    /// [`Error::CapabilityExpired`] when the signature is valid but the token
    /// is outside its validity window.
    pub fn verify_signature_at(&self, pinned: &PublicKey, now: u64) -> Result<bool> {
        if !self.verify_signature(pinned)? {
            return Ok(false);
        }
        self.validate_time(now)?;
        Ok(true)
    }

    /// Check whether this token is expired at the given unix timestamp.
    #[must_use]
    pub fn is_expired_at(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Check whether this token is valid at the given unix timestamp
    /// (issued_at <= now < expires_at).
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        now >= self.issued_at && now < self.expires_at
    }

    /// Validate time bounds, returning an error on failure.
    pub fn validate_time(&self, now: u64) -> Result<()> {
        if now < self.issued_at {
            return Err(Error::CapabilityNotYetValid {
                not_before: self.issued_at,
            });
        }
        if now >= self.expires_at {
            return Err(Error::CapabilityExpired {
                expires_at: self.expires_at,
            });
        }
        Ok(())
    }
}
