use chio_core_types::capability::{
    attenuation::{
        compute_attenuation_witness, scope_hash, Attenuation, AttenuationProof, DelegationLink,
        DelegationLinkBody,
    },
    features::CapabilityNegotiation,
    scope::{ChioScope, Operation, ToolGrant},
    token::{
        CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody,
        CapabilityTokenSigningBody, CHIO_CAPABILITY_SCHEMA,
    },
};
use chio_core_types::crypto::{
    sign_wrapped_for_identity, AuthorityRole, KeyId, KeySet, Keypair, RoleSigner, Signature,
};
use chio_kernel_core::{
    verify_capability_full_with_evidence, CapabilityError, CapabilityEvidenceContext,
    CapabilityFeatureContext, FixedClock, NoopBudgetRegistry, VerifiedCapability,
};
use std::sync::Arc;

#[path = "support/charged.rs"]
mod charged;
#[path = "support/role_keys.rs"]
mod role_keys;
use role_keys::{capability_signer, PinnedRoleKeys};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn subject_signer(key: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(key.clone()))
}

fn resign(issuer: &Keypair, token: &CapabilityToken) -> Result<Signature> {
    let (outcome, _) = sign_wrapped_for_identity(
        &capability_signer(issuer),
        &issuer.public_key(),
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )?;
    Ok(outcome.signature)
}

fn scope(tools: &[&str]) -> ChioScope {
    ChioScope {
        grants: tools
            .iter()
            .map(|tool| ToolGrant {
                server_id: "server".into(),
                tool_name: (*tool).into(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: Vec::new(),
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            })
            .collect(),
        ..Default::default()
    }
}

fn issue_child(
    parent: &CapabilityToken,
    signer: &Keypair,
    issuer: &Keypair,
    subject: KeyId,
    id: &str,
    scope: ChioScope,
    proof: bool,
) -> Result<CapabilityToken> {
    assert_eq!(parent.subject, signer.public_key().id());
    let mut chain = parent.delegation_chain.clone();
    chain.push(DelegationLink::sign(
        DelegationLinkBody {
            capability_id: parent.id.clone(),
            delegator: signer.public_key().id(),
            delegatee: subject,
            attenuations: Vec::new(),
            timestamp: 110,
            scope_hash: scope_hash(&parent.scope)?,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(signer),
    )?);
    let body = CapabilityTokenBody {
        id: id.into(),
        issuer: issuer.public_key().id(),
        subject,
        scope: scope.clone(),
        issued_at: 110,
        expires_at: 250,
        delegation_chain: chain,
        aggregate_invocation_budget: None,
    };
    let keys = KeySet::from_untrusted_keys(
        parent
            .keys
            .iter()
            .flat_map(|set| set.iter().map(|(_, key)| key.clone()))
            .chain(std::iter::once(signer.public_key())),
    )?;
    let attenuation_proof = if proof {
        Some(AttenuationProof {
            parent_scope_hash: scope_hash(&parent.scope)?,
            child_scope_hash: scope_hash(&scope)?,
            normalized_subset_proof: compute_attenuation_witness(&parent.scope, &scope)?,
        })
    } else {
        None
    };
    let ca = capability_signer(issuer);
    let pin = issuer.public_key();
    if !proof && scope_hash(&parent.scope)? == scope_hash(&body.scope)? {
        let token = CapabilityToken::sign_with_keys(body, keys, &ca)?;
        assert!(token.verify_signature(&pin)?);
        return Ok(token);
    }
    if parent.delegation_chain.is_empty() && parent.scope.authorizes_delegation() {
        if let Some(attenuation_proof) = attenuation_proof {
            let token = CapabilityToken::sign_attenuated_with_keys(
                CapabilityTokenAttenuationBody {
                    body,
                    caveats: Vec::new(),
                    scope_attenuations: Vec::new(),
                    budget_share_bps: Some(1000),
                    attenuation_proof,
                },
                keys,
                &ca,
            )?;
            assert!(token.verify_signature(&pin)?);
            return Ok(token);
        }
    }

    // Ordinary issuance refuses multi-hop attenuation, missing delegation
    // grants and hidden widening. Exercise the verifier with real CA-signed
    // records for these cases, carrying the ancestors separately.
    let signed = CapabilityTokenSigningBody {
        schema: CHIO_CAPABILITY_SCHEMA.into(),
        body,
        caveats: Vec::new(),
        scope_attenuations: None,
        budget_share_bps: proof.then_some(1000),
        attenuation_proof,
    };
    let (outcome, _) = sign_wrapped_for_identity(&ca, &pin, CHIO_CAPABILITY_SCHEMA, &signed)?;
    let mut wire = serde_json::to_value(&signed)?;
    wire["signature"] = serde_json::to_value(outcome.signature)?;
    wire["keys"] = serde_json::to_value(keys)?;
    let token: CapabilityToken = serde_json::from_value(wire)?;
    assert!(token.verify_signature(&pin)?);
    Ok(token)
}

struct Fixture {
    issuer: Keypair,
    root_key: Keypair,
    child_key: Keypair,
    root: CapabilityToken,
    child: CapabilityToken,
    leaf: CapabilityToken,
}

fn fixture() -> Result<Fixture> {
    fixture_with_delegated_tools(&["read"])
}

fn fixture_with_delegated_tools(tools: &[&str]) -> Result<Fixture> {
    let issuer = Keypair::generate();
    let root_key = Keypair::generate();
    let child_key = Keypair::generate();
    let root = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "root".into(),
            issuer: issuer.public_key().id(),
            subject: root_key.public_key().id(),
            scope: scope(&["read", "write"]),
            issued_at: 100,
            expires_at: 300,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )?;
    let child = issue_child(
        &root,
        &root_key,
        &issuer,
        child_key.public_key().id(),
        "child",
        scope(tools),
        true,
    )?;
    let mut leaf_scope = scope(tools);
    leaf_scope
        .grants
        .iter_mut()
        .find(|grant| grant.tool_name == "read")
        .ok_or("missing delegated read grant")?
        .max_invocations = Some(1);
    let leaf = issue_child(
        &child,
        &child_key,
        &issuer,
        Keypair::generate().public_key().id(),
        "leaf",
        leaf_scope,
        true,
    )?;
    Ok(Fixture {
        issuer,
        root_key,
        child_key,
        root,
        child,
        leaf,
    })
}

fn accepted(
    f: &Fixture,
    ancestors: &[CapabilityToken],
    leaf: &CapabilityToken,
    peer: &CapabilityNegotiation,
) -> Result<bool> {
    let root_hash = scope_hash(&f.root.scope)?;
    let issuer_id = f.issuer.public_key().id();
    let resolver = |id: &KeyId| (*id == issuer_id).then(|| root_hash.clone());
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [f.issuer.public_key()]);
    Ok(verify_capability_full_with_evidence(
        leaf,
        &keys,
        &FixedClock::new(150),
        CapabilityEvidenceContext {
            features: CapabilityFeatureContext {
                peer,
                direct_root: None,
            },
            ancestors,
        },
        &resolver,
        &mut NoopBudgetRegistry,
    )
    .is_ok())
}

fn verify_with_root(
    f: &Fixture,
    ancestors: &[CapabilityToken],
    leaf: &CapabilityToken,
    direct_root: Option<&CapabilityToken>,
) -> Result<std::result::Result<VerifiedCapability, CapabilityError>> {
    let root_hash = scope_hash(&f.root.scope)?;
    let issuer_id = f.issuer.public_key().id();
    let resolver = |id: &KeyId| (*id == issuer_id).then(|| root_hash.clone());
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [f.issuer.public_key()]);
    let peer = CapabilityNegotiation::v1_default();
    Ok(verify_capability_full_with_evidence(
        leaf,
        &keys,
        &FixedClock::new(150),
        CapabilityEvidenceContext {
            features: CapabilityFeatureContext {
                peer: &peer,
                direct_root,
            },
            ancestors,
        },
        &resolver,
        &mut NoopBudgetRegistry,
    ))
}

fn lineage_refusal(
    f: &Fixture,
    ancestors: &[CapabilityToken],
    leaf: &CapabilityToken,
    direct_root: Option<&CapabilityToken>,
) -> Result<String> {
    match verify_with_root(f, ancestors, leaf, direct_root)? {
        Err(CapabilityError::AttenuationViolation(reason)) => Ok(reason),
        other => Err(format!("expected owning lineage refusal, got {other:?}").into()),
    }
}

#[test]
fn signed_lineage_refuses_missing_delegate_for_each_grant_family() -> Result {
    use chio_core_types::capability::scope::{PromptGrant, ResourceGrant};
    for family in ["tool", "resource", "prompt"] {
        let mut f = fixture()?;
        let mut root_scope = ChioScope::default();
        match family {
            "tool" => {
                root_scope = scope(&["read"]);
                root_scope.grants[0].operations = vec![Operation::Invoke];
            }
            "resource" => root_scope.resource_grants.push(ResourceGrant {
                uri_pattern: "data:*".into(),
                operations: vec![Operation::Read],
            }),
            _ => root_scope.prompt_grants.push(PromptGrant {
                prompt_name: "prompt".into(),
                operations: vec![Operation::Get],
            }),
        }
        let mut root_body = f.root.body();
        root_body.scope = root_scope.clone();
        f.root = CapabilityToken::sign(root_body, &capability_signer(&f.issuer))?;
        f.child = issue_child(
            &f.root,
            &f.root_key,
            &f.issuer,
            f.child_key.public_key().id(),
            "child",
            root_scope.clone(),
            true,
        )?;
        f.leaf = issue_child(
            &f.child,
            &f.child_key,
            &f.issuer,
            f.leaf.subject,
            "leaf",
            root_scope,
            true,
        )?;
        let error = lineage_refusal(&f, &[f.root.clone(), f.child.clone()], &f.leaf, None)?;
        assert!(
            error.contains("signed parent does not grant delegation for the child scope"),
            "{family}: {error}"
        );
    }
    Ok(())
}

#[test]
fn signed_lineage_refuses_invalid_link_times_at_the_validity_boundary() -> Result {
    for timestamp in [99, 111, 300] {
        let f = fixture()?;
        let mut child = f.child.clone();
        let mut leaf = f.leaf.clone();
        let index = usize::from(timestamp != 99);
        let mut body = leaf.delegation_chain[index].body();
        body.timestamp = timestamp;
        leaf.delegation_chain[index] = DelegationLink::sign(
            body,
            &subject_signer(if index == 0 {
                &f.root_key
            } else {
                &f.child_key
            }),
        )?;
        if index == 0 {
            child.delegation_chain[0] = leaf.delegation_chain[0].clone();
            child.signature = resign(&f.issuer, &child)?;
        }
        leaf.signature = resign(&f.issuer, &leaf)?;
        let error = lineage_refusal(&f, &[f.root.clone(), child], &leaf, None)?;
        assert!(
            error.contains("delegated validity or budget share widens its signed parent"),
            "{timestamp}: {error}"
        );
    }
    Ok(())
}

#[test]
fn signed_lineage_refuses_repeated_identity() -> Result {
    let f = fixture()?;
    let mut repeated = f.leaf.clone();
    repeated.id = f.child.id.clone();
    repeated.signature = resign(&f.issuer, &repeated)?;
    let error = lineage_refusal(&f, &[f.root.clone(), f.child.clone()], &repeated, None)?;
    assert!(
        error.contains("signed lineage repeats a capability identity"),
        "{error}"
    );
    Ok(())
}

#[test]
fn negotiated_root_with_another_body_is_refused() -> Result {
    let f = fixture()?;
    let mut another_body = f.root.body();
    another_body.id = "other-root".into();
    let other_root = CapabilityToken::sign(another_body, &capability_signer(&f.issuer))?;
    let error = lineage_refusal(
        &f,
        &[f.root.clone(), f.child.clone()],
        &f.leaf,
        Some(&other_root),
    )?;
    assert!(
        error.contains("signed lineage differs from the negotiated family root"),
        "{error}"
    );
    Ok(())
}

#[test]
fn recursive_narrowing_requires_complete_signed_evidence() -> Result {
    let f = fixture()?;
    let peer = CapabilityNegotiation::v1_default();
    assert!(accepted(
        &f,
        &[f.root.clone(), f.child.clone()],
        &f.leaf,
        &peer
    )?);
    assert!(!accepted(&f, &[], &f.leaf, &peer)?);
    assert!(!accepted(
        &f,
        std::slice::from_ref(&f.root),
        &f.leaf,
        &peer
    )?);
    assert!(!accepted(
        &f,
        &[f.child.clone(), f.root.clone()],
        &f.leaf,
        &peer
    )?);
    Ok(())
}

#[test]
fn tampered_signed_ancestors_and_disabled_binding_are_rejected() -> Result {
    let f = fixture()?;
    let mut peer = CapabilityNegotiation::v1_default();
    let mut bad = f.child.clone();
    bad.scope = scope(&["read", "write"]);
    assert!(!accepted(&f, &[f.root.clone(), bad], &f.leaf, &peer)?);
    let mut bad_root = f.root.body();
    bad_root.expires_at = 140;
    let expired = CapabilityToken::sign(bad_root, &capability_signer(&f.issuer))?;
    assert!(!accepted(&f, &[expired, f.child.clone()], &f.leaf, &peer)?);
    peer.features
        .insert("delegation_chain_binding".into(), false);
    assert!(!accepted(
        &f,
        &[f.root.clone(), f.child.clone()],
        &f.leaf,
        &peer
    )?);
    Ok(())
}

#[test]
fn correctly_signed_hidden_widening_is_rejected() -> Result {
    let f = fixture()?;
    let peer = CapabilityNegotiation::v1_default();
    // All signatures and link hashes are internally consistent. The middle
    // token secretly grants an extra tool that the root never held.
    let widened = issue_child(
        &f.root,
        &f.root_key,
        &f.issuer,
        f.child_key.public_key().id(),
        "child",
        scope(&["read", "write", "delete"]),
        false,
    )?;
    let leaf = issue_child(
        &widened,
        &f.child_key,
        &f.issuer,
        f.leaf.subject,
        "leaf",
        scope(&["read"]),
        true,
    )?;
    assert!(!accepted(&f, &[f.root.clone(), widened], &leaf, &peer)?);
    Ok(())
}

#[test]
fn signed_ancestor_from_another_prefix_is_rejected() -> Result {
    let f = fixture()?;
    let peer = CapabilityNegotiation::v1_default();
    let mut body = f.root.body();
    body.id = "another-root".into();
    let another = CapabilityToken::sign(body, &capability_signer(&f.issuer))?;
    let child = issue_child(
        &another,
        &f.root_key,
        &f.issuer,
        f.child_key.public_key().id(),
        "child",
        scope(&["read"]),
        true,
    )?;
    assert!(!accepted(&f, &[f.root.clone(), child], &f.leaf, &peer)?);
    Ok(())
}

#[test]
fn a_signed_leaf_cannot_extend_its_parents_validity_or_budget_share() -> Result {
    let f = fixture()?;
    let peer = CapabilityNegotiation::v1_default();
    let mut late = f.leaf.clone();
    late.expires_at = 260;
    late.signature = resign(&f.issuer, &late)?;
    assert!(!accepted(
        &f,
        &[f.root.clone(), f.child.clone()],
        &late,
        &peer
    )?);
    let mut oversized = f.leaf.clone();
    oversized.budget_share_bps = Some(1001);
    oversized.signature = resign(&f.issuer, &oversized)?;
    assert!(!accepted(
        &f,
        &[f.root.clone(), f.child.clone()],
        &oversized,
        &peer
    )?);
    Ok(())
}

/// Hedged signing: a negotiated family root re-signed over the same body is
/// the same root. Identity is the signing body, not the signature bytes.
#[test]
fn negotiated_root_resigned_over_the_same_body_is_accepted() -> Result {
    let f = fixture()?;
    let mut resigned_root = f.root.clone();
    resigned_root.signature = resign(&f.issuer, &f.root)?;
    assert!(resigned_root.verify_signature(&f.issuer.public_key())?);
    let ancestors = [f.root.clone(), f.child.clone()];

    let verified = verify_with_root(&f, &ancestors, &f.leaf, Some(&resigned_root))?
        .map_err(|error| format!("re-signed negotiated root refused: {error:?}"))?;
    assert_eq!(verified.id(), f.leaf.id);
    Ok(())
}

/// A parent whose delegation prefix carries re-signed links over the same
/// link bodies matches the leaf's prefix.
#[test]
fn delegation_prefix_with_resigned_links_over_the_same_bodies_is_accepted() -> Result {
    let f = fixture()?;
    let mut child = f.child.clone();
    child.delegation_chain[0] = DelegationLink::sign(
        f.child.delegation_chain[0].body(),
        &subject_signer(&f.root_key),
    )?;
    child.signature = resign(&f.issuer, &child)?;
    let peer = CapabilityNegotiation::v1_default();

    assert!(accepted(&f, &[f.root.clone(), child], &f.leaf, &peer)?);
    Ok(())
}

/// A parent whose delegation prefix carries a link with another body, even
/// one validly signed by the same delegator, does not match the leaf's prefix.
#[test]
fn delegation_prefix_with_a_changed_link_body_is_refused() -> Result {
    let f = fixture()?;
    let mut child = f.child.clone();
    let mut changed = f.child.delegation_chain[0].body();
    changed.timestamp = 105;
    child.delegation_chain[0] = DelegationLink::sign(changed, &subject_signer(&f.root_key))?;
    child.signature = resign(&f.issuer, &child)?;

    let error = lineage_refusal(&f, &[f.root.clone(), child], &f.leaf, None)?;
    assert!(
        error.contains("signed ancestor does not match the exact delegation prefix"),
        "{error}"
    );
    Ok(())
}

#[test]
fn evaluate_full_pins_plain_root_and_pass_through_even_with_binding_disabled() -> Result {
    use chio_kernel_core::{evaluate_full, EvaluateInput, PortableToolCallRequest};

    let f = fixture()?;
    let registered = scope(&["read", "write"]);
    let exact = scope_hash(&registered)?;
    let different = scope_hash(&scope(&["read"]))?;
    let plain = issue_child(
        &f.root,
        &f.root_key,
        &f.issuer,
        f.child_key.public_key().id(),
        "pass-through",
        registered,
        false,
    )?;
    let issuer_id = f.issuer.public_key().id();
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [f.issuer.public_key()]);
    let mut peer = CapabilityNegotiation::v1_default();
    peer.features
        .insert("delegation_chain_binding".into(), false);
    let clock = FixedClock::new(150);
    for (token, agent) in [(&f.root, &f.root_key), (&plain, &f.child_key)] {
        let request = PortableToolCallRequest {
            request_id: "root-check".into(),
            tool_name: "read".into(),
            server_id: "server".into(),
            agent_id: agent.public_key().id().to_hex(),
            arguments: serde_json::json!({}),
        };
        let run = |pinned: &str| {
            let resolver = |id: &KeyId| (*id == issuer_id).then(|| pinned.to_string());
            evaluate_full(
                EvaluateInput {
                    request: &request,
                    capability: token,
                    keys: &keys,
                    clock: &clock,
                    guards: &[],
                    session_filesystem_roots: None,
                },
                &peer,
                &resolver,
                &mut NoopBudgetRegistry,
            )
        };
        let valid = run(&exact);
        assert!(valid.is_allow(), "{}: {valid:?}", token.id);
        let denied = run(&different);
        assert!(denied.is_deny(), "{}: {denied:?}", token.id);
        assert!(denied.verified.is_none() && denied.matched_grant_index.is_none());
        assert!(
            denied
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("pinned issuer scope")),
            "{denied:?}"
        );
    }
    Ok(())
}

#[test]
fn signed_lineage_enforces_each_delegators_declared_expiry() -> Result {
    let f = fixture()?;
    let pin = f.issuer.public_key();
    for (index, key) in [(0, &f.root_key), (1, &f.child_key)] {
        // Each child expires at 250. At the first hop keep the signed
        // prefix identical in the intermediate and terminal records.
        for bound in [250, 249] {
            let mut child = f.child.clone();
            let mut leaf = f.leaf.clone();
            let mut link = leaf.delegation_chain[index].body();
            link.attenuations.push(Attenuation::ShortenExpiry {
                new_expires_at: bound,
            });
            let signed = DelegationLink::sign(link, &subject_signer(key))?;
            assert!(signed.verify_signature(&key.public_key())?);
            if index == 0 {
                child.delegation_chain[0] = signed.clone();
                child.signature = resign(&f.issuer, &child)?;
            }
            leaf.delegation_chain[index] = signed;
            leaf.signature = resign(&f.issuer, &leaf)?;
            assert!(child.verify_signature(&pin)?);
            assert!(leaf.verify_signature(&pin)?);
            let ancestors = [f.root.clone(), child];
            if bound == 250 {
                let verified = verify_with_root(&f, &ancestors, &leaf, None)?
                    .map_err(|error| format!("valid link {index} expiry refused: {error:?}"))?;
                assert_eq!(verified.id(), leaf.id);
            } else {
                let reason = lineage_refusal(&f, &ancestors, &leaf, None)?;
                assert!(
                    reason.contains("declared ShortenExpiry step"),
                    "link {index}: {reason}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn signed_lineage_refuses_delegation_from_a_security_bound_parent() -> Result {
    use chio_core_types::capability::caveat::{
        CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA,
    };

    let f = fixture()?;
    let pin = f.issuer.public_key();
    let verified = verify_with_root(&f, std::slice::from_ref(&f.root), &f.child, None)?
        .map_err(|error| format!("unbound parent refused: {error:?}"))?;
    assert_eq!(verified.id(), f.child.id);

    // Reissue the same parent body with a signed context. Keep the child's
    // original link, subset proof, time window and issuer signature intact.
    let binding = CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: "tenant-a".into(),
        lineage_id: "lineage-a".into(),
        session_id: "session-a".into(),
        principal_id: f.root_key.public_key().id().to_hex(),
        isolation_epoch_id: "epoch-a".into(),
        context_generation: 1,
        workload_id: "workload-a".into(),
        server_id: "server".into(),
        workload_signer_public_key: Keypair::generate().public_key().to_text(),
    };
    let bound = CapabilityToken::sign_with_security_binding(
        f.root.body(),
        binding.clone(),
        &capability_signer(&f.issuer),
    )?;
    assert!(bound.verify_signature(&pin)?);
    assert_eq!(bound.security_binding()?, Some(binding));
    assert_eq!(
        lineage_refusal(&f, &[bound], &f.child, None)?,
        "a security-bound parent cannot be delegated"
    );
    Ok(())
}

fn verified_lineage(
    f: &Fixture,
    parents: &[CapabilityToken],
    leaf: &CapabilityToken,
) -> Result<VerifiedCapability> {
    Ok(verify_with_root(f, parents, leaf, None)?
        .map_err(|error| format!("valid lineage refused: {error:?}"))?)
}

#[test]
fn signed_empty_scope_still_requires_parent_delegation() -> Result {
    let mut f = fixture()?;
    for delegate in [true, false] {
        let mut body = f.root.body();
        body.scope = scope(&["read"]);
        if !delegate {
            body.scope.grants[0].operations = vec![Operation::Invoke];
        }
        f.root = CapabilityToken::sign(body, &capability_signer(&f.issuer))?;
        assert!(f.root.verify_signature(&f.issuer.public_key())?);
        let empty = issue_child(
            &f.root,
            &f.root_key,
            &f.issuer,
            f.child.subject,
            "empty",
            ChioScope::default(),
            true,
        )?;
        assert!(empty.attenuation_proof.is_some());
        let parents = std::slice::from_ref(&f.root);
        if delegate {
            assert_eq!(verified_lineage(&f, parents, &empty)?.id(), empty.id);
        } else {
            assert_eq!(
                lineage_refusal(&f, parents, &empty, None)?,
                "signed parent does not grant delegation for the child scope"
            );
        }
    }
    Ok(())
}

#[test]
fn signed_plain_link_rejects_reflected_steps_and_wrong_predecessor_hash() -> Result {
    let f = fixture()?;
    let plain = issue_child(
        &f.root,
        &f.root_key,
        &f.issuer,
        f.child.subject,
        "plain",
        f.root.scope.clone(),
        false,
    )?;
    let parents = std::slice::from_ref(&f.root);
    assert_eq!(verified_lineage(&f, parents, &plain)?.id(), plain.id);
    let mut declared = plain.delegation_chain[0].body();
    declared.attenuations.push(Attenuation::ShortenExpiry {
        new_expires_at: plain.expires_at,
    });
    let mut wrong = plain.delegation_chain[0].body();
    wrong.scope_hash = scope_hash(&f.child.scope)?;
    assert_ne!(wrong.scope_hash, declared.scope_hash);
    for (body, expected) in [
        (declared, "plain delegation link declares attenuation steps"),
        (
            wrong,
            "delegation link scope differs from its signed ancestor scope",
        ),
    ] {
        let mut child = plain.clone();
        let link = DelegationLink::sign(body, &subject_signer(&f.root_key))?;
        assert!(link.verify_signature(&f.root_key.public_key())?);
        child.delegation_chain[0] = link;
        child.signature = resign(&f.issuer, &child)?;
        assert!(child.verify_signature(&f.issuer.public_key())?);
        assert_eq!(lineage_refusal(&f, parents, &child, None)?, expected);
    }
    Ok(())
}

#[test]
fn signed_leaf_must_honor_its_own_expiry_declaration() -> Result {
    let f = fixture()?;
    let mut leaf = f.leaf.clone();
    assert!(leaf.delegation_chain[1].attenuations.is_empty());
    leaf.scope_attenuations = Some(vec![Attenuation::ShortenExpiry {
        new_expires_at: leaf.expires_at - 1,
    }]);
    leaf.signature = resign(&f.issuer, &leaf)?;
    assert!(leaf.verify_signature(&f.issuer.public_key())?);
    let error = lineage_refusal(&f, &[f.root.clone(), f.child.clone()], &leaf, None)?;
    assert!(
        error.contains("declared ShortenExpiry step (249)"),
        "{error}"
    );
    Ok(())
}

#[test]
fn signed_leaf_cannot_omit_a_reduced_parent_share() -> Result {
    let f = fixture()?;
    let parents = [f.root.clone(), f.child.clone()];
    assert_eq!(f.child.budget_share_bps, Some(1000));
    assert_eq!(verified_lineage(&f, &parents, &f.leaf)?.id(), f.leaf.id);
    let mut omitted = f.leaf.clone();
    omitted.budget_share_bps = None;
    omitted.signature = resign(&f.issuer, &omitted)?;
    assert!(omitted.verify_signature(&f.issuer.public_key())?);
    assert_eq!(
        lineage_refusal(&f, &parents, &omitted, None)?,
        "delegated validity or budget share widens its signed parent"
    );
    Ok(())
}

#[test]
fn signed_delegation_may_end_but_cannot_begin_at_parent_expiry() -> Result {
    let f = fixture()?;
    // Keep both starts inside the skew allowance at now=150. Each child
    // lives one second and its link is signed at precisely its issuance.
    let mut parent = f.child.clone();
    parent.expires_at = 160;
    parent.signature = resign(&f.issuer, &parent)?;
    assert!(parent.verify_signature(&f.issuer.public_key())?);
    let parents = [f.root.clone(), parent];
    for issued_at in [159, 160] {
        let mut leaf = f.leaf.clone();
        leaf.issued_at = issued_at;
        leaf.expires_at = issued_at + 1;
        let mut body = leaf.delegation_chain[1].body();
        body.timestamp = issued_at;
        let link = DelegationLink::sign(body, &subject_signer(&f.child_key))?;
        assert!(link.verify_signature(&f.child_key.public_key())?);
        leaf.delegation_chain[1] = link;
        leaf.signature = resign(&f.issuer, &leaf)?;
        assert!(leaf.verify_signature(&f.issuer.public_key())?);
        if issued_at == 159 {
            assert_eq!(verified_lineage(&f, &parents, &leaf)?.id(), leaf.id);
        } else {
            assert_eq!(
                lineage_refusal(&f, &parents, &leaf, None)?,
                "delegated validity or budget share widens its signed parent"
            );
        }
    }
    Ok(())
}

#[test]
fn signed_ancestor_identity_and_window_are_checked_after_issuer_authentication() -> Result {
    use chio_core_types::crypto::verify_wrapped;

    let f = fixture()?;
    for (id, issued_at, expires_at, expected) in [
        ("root", 160, 160, "capability issuance must precede expiry"),
        ("root", 160, 155, "capability issuance must precede expiry"),
        ("", 100, 300, "capability id must not be empty"),
    ] {
        let mut parent = f.root.clone();
        parent.id = id.into();
        parent.issued_at = issued_at;
        parent.expires_at = expires_at;
        assert!(matches!(
            verify_with_root(&f, std::slice::from_ref(&parent), &f.child, None)?,
            Err(CapabilityError::InvalidSignature)
        ));
        parent.signature = resign(&f.issuer, &parent)?;
        verify_wrapped(
            &f.issuer.public_key(),
            CHIO_CAPABILITY_SCHEMA,
            &parent.signing_body(),
            &parent.signature,
        )?;
        assert_eq!(lineage_refusal(&f, &[parent], &f.child, None)?, expected);
    }
    Ok(())
}

#[test]
fn receipt_admission_binds_two_hop_grant_to_leaf_holder_and_depth() -> Result {
    use chio_core_types::receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        economics::FinancialReceiptMetadata,
        kinds::TrustLevel,
    };
    use chio_kernel_core::{
        evaluate_for_receipt, EvaluateInput, PortableToolCallRequest, ReceiptOperation,
        ReceiptSigner, ReceiptSigningError,
    };
    use serde_json::json;

    // The read grant moves from index 0 at the root to index 1 on the leaf.
    let f = fixture_with_delegated_tools(&["write", "read"])?;
    let issuer = f.issuer.public_key().id();
    let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [f.issuer.public_key()]);
    let authorized = scope_hash(&scope(&["read", "write"]))?;
    let resolver = |id: &KeyId| (*id == issuer).then(|| authorized.clone());
    let holder = f.leaf.subject;
    let root_subject = f.root_key.public_key().id();
    assert_ne!(holder, root_subject);
    assert_ne!(issuer, root_subject);
    assert_ne!(issuer, holder);
    let ancestors = [f.root, f.child];
    let request = PortableToolCallRequest {
        request_id: "delegated-read".into(),
        tool_name: "read".into(),
        server_id: "server".into(),
        agent_id: holder.to_hex(),
        arguments: json!({}),
    };
    let key = Keypair::generate();
    let pinned = key.public_key();
    let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    let signer = ReceiptSigner::new(&role).map_err(|e| format!("receipt signer: {e:?}"))?;
    let admit = || -> Result<chio_kernel_core::ReceiptAdmission> {
        let (verdict, admission) = evaluate_for_receipt(
            EvaluateInput {
                request: &request,
                capability: &f.leaf,
                keys: &keys,
                clock: &FixedClock::new(150),
                guards: &[],
                session_filesystem_roots: None,
            },
            CapabilityEvidenceContext {
                features: CapabilityFeatureContext {
                    peer: &CapabilityNegotiation::v1_default(),
                    direct_root: None,
                },
                ancestors: &ancestors,
            },
            &resolver,
            &mut NoopBudgetRegistry,
            ReceiptOperation {
                request_id: &request.request_id,
                tenant_id: Some("tenant-a"),
                operation_id: None,
                signer: pinned.id(),
            },
        )
        .map_err(|e| format!("delegated receipt evaluation: {e:?}"))?;
        assert!(verdict.is_allow(), "{:?}", verdict.reason);
        assert_eq!(verdict.matched_grant_index, Some(1));
        assert_eq!(
            verdict.verified.as_ref().map(VerifiedCapability::issuer),
            Some(issuer)
        );
        assert_eq!(
            verdict.verified.as_ref().map(VerifiedCapability::subject),
            Some(holder)
        );
        Ok(admission.ok_or("missing receipt admission")?)
    };

    let output = br#"{"read":true}"#;
    let metadata = json!({
        "receipt_context": {"request_id": request.request_id},
        "attribution": {
            "issuer_key": issuer.to_hex(),
            "subject_key": holder.to_hex(),
            "grant_index": 1,
            "delegation_depth": 2
        }
    });
    let body = ChioReceiptBody {
        id: "delegated-read-nonce".into(),
        timestamp: 150,
        capability_id: f.leaf.id.clone(),
        tool_server: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        action: ToolCallAction::from_parameters(request.arguments.clone())?,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: chio_core_types::crypto::sha256_hex(output),
        policy_hash: "0".repeat(64),
        evidence: Vec::new(),
        metadata: Some(metadata.clone()),
        trust_level: TrustLevel::Mediated,
        tenant_id: Some("tenant-a".into()),
        signer: pinned.id(),
        subject: None,
    };
    let receipt = admit()?
        .sign(body.clone(), &signer, output)
        .map_err(|e| format!("delegated receipt signing: {e:?}"))?;
    assert!(receipt.verify_signature_for_subject(&pinned, &holder)?);
    let signed = receipt.metadata.as_ref().ok_or("missing signed metadata")?;
    for field in ["attribution", "receipt_context"] {
        assert_eq!(signed.get(field), metadata.get(field));
    }

    for (field, value) in [
        ("subject_key", json!(root_subject.to_hex())),
        ("delegation_depth", json!(0)),
    ] {
        let mut wrong = body.clone();
        wrong.metadata.as_mut().ok_or("missing metadata")?["attribution"][field] = value;
        assert_eq!(
            admit()?.sign(wrong, &signer, output).err(),
            Some(ReceiptSigningError::AdmissionMismatch),
            "{field}"
        );
    }

    // Fresh charges record the capability issuer as budget holder. The
    // financial projection must stand on its own when attribution is absent.
    for attributed in [true, false] {
        let mut charged_body = body.clone();
        let fields = charged_body
            .metadata
            .as_mut()
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("missing receipt metadata")?;
        if !attributed {
            fields.remove("attribution");
        }
        let financial = charged::block(issuer, 1, 2);
        fields.insert("financial".into(), financial.clone());
        let receipt = admit()?
            .sign(charged_body.clone(), &signer, output)
            .map_err(|e| format!("charged receipt signing (attributed={attributed}): {e:?}"))?;
        assert!(receipt.verify_signature_for_subject(&pinned, &holder)?);
        let signed = receipt.metadata.as_ref().ok_or("missing signed charge")?;
        assert_eq!(signed.get("attribution").is_some(), attributed);
        assert_eq!(signed.get("financial"), Some(&financial));
        let charge: FinancialReceiptMetadata = serde_json::from_value(financial)?;
        assert_eq!(charge.root_budget_holder, issuer.to_hex());
        assert_eq!(charge.delegation_depth, 2);
        assert_eq!(charge.grant_index, 1);

        for (field, value) in [
            ("root_budget_holder", json!(root_subject.to_hex())),
            ("root_budget_holder", json!(holder.to_hex())),
            ("delegation_depth", json!(0)),
            ("delegation_depth", json!(1)),
            ("grant_index", json!(0)),
        ] {
            let mut wrong = charged_body.clone();
            wrong.metadata.as_mut().ok_or("missing charge")?["financial"][field] = value;
            assert_eq!(
                admit()?.sign(wrong, &signer, output).err(),
                Some(ReceiptSigningError::AdmissionMismatch),
                "financial.{field} with attribution={attributed}"
            );
        }
    }
    Ok(())
}
