use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use serde::Serialize;

use super::aggregate_invocation::{
    verify_aggregate_invocation_budget, AggregateBudgetRootBinding, AggregateInvocationBudget,
    AggregateInvocationScope,
};
use super::attenuation::{
    compute_attenuation_witness, delegate, scope_hash, validate_delegation_chain_with_trust_root,
    Attenuation, AttenuationProof, DelegationLink, DelegationLinkBody, DelegationParent,
};
use super::scope::{ChioScope, Operation, PromptGrant, ResourceGrant, ToolGrant};
use super::tests::{capability_signer, delegator_keys, subject_signer};
use super::token::{
    CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody,
    CapabilityTokenSigningBody, CHIO_CAPABILITY_SCHEMA,
};
use crate::canonical::canonical_json_bytes;
use crate::crypto::KeyId;
use crate::crypto::{Keypair, PublicKey};
use crate::delegation_receipt::ScopeAttenuation;
use crate::error::Error;
use alloc::sync::Arc;

type TestResult = core::result::Result<(), Box<dyn std::error::Error>>;

fn tool_scope(delegable: bool) -> ChioScope {
    let mut operations = vec![Operation::Invoke];
    if delegable {
        operations.push(Operation::Delegate);
    }
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "server".to_string(),
            tool_name: "tool".to_string(),
            operations,
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn token_body(
    id: &str,
    issuer: &PublicKey,
    subject: &PublicKey,
    scope: ChioScope,
) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: id.to_string(),
        issuer: issuer.id(),
        subject: subject.id(),
        scope,
        issued_at: 100,
        expires_at: 1_000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

fn signed_family_root(
    id: &str,
    issuer: &Arc<Keypair>,
    subject: &Arc<Keypair>,
    max_invocations: u32,
) -> crate::error::Result<CapabilityToken> {
    CapabilityToken::sign_aggregate_family_root(
        token_body(
            id,
            &issuer.public_key(),
            &subject.public_key(),
            tool_scope(true),
        ),
        max_invocations,
        &capability_signer(issuer),
    )
}

fn signed_link(
    root: &CapabilityToken,
    subject: &Arc<Keypair>,
    delegatee: &PublicKey,
    aggregate_budget: Option<super::aggregate_invocation::AggregateBudgetDelegationMarker>,
) -> crate::error::Result<DelegationLink> {
    DelegationLink::sign(
        DelegationLinkBody {
            capability_id: root.id.clone(),
            delegator: root.subject,
            delegatee: delegatee.id(),
            attenuations: vec![],
            timestamp: 200,
            scope_hash: scope_hash(&root.scope)?,
            aggregate_budget,
            cumulative_approval: None,
        },
        &subject_signer(subject),
    )
}

#[test]
fn delegation_marker_rejects_noncanonical_root_digest() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-invalid-marker", &issuer, &subject, 2)?;
    let marker = super::aggregate_invocation::AggregateBudgetDelegationMarker {
        root_binding_digest: "root-binding-digest".to_string(),
        max_invocations: 2,
    };

    assert!(signed_link(&root, &subject, &delegatee.public_key(), Some(marker)).is_err());
    Ok(())
}

fn sign_narrowed(
    body: CapabilityTokenBody,
    parent: &ChioScope,
    delegator: &PublicKey,
    issuer: &Arc<Keypair>,
) -> crate::error::Result<CapabilityToken> {
    let anchor = scope_hash(parent)?;
    let proof = AttenuationProof {
        parent_scope_hash: anchor.clone(),
        child_scope_hash: scope_hash(&body.scope)?,
        normalized_subset_proof: compute_attenuation_witness(parent, &body.scope)?,
    };
    let token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys(core::slice::from_ref(delegator)),
        &capability_signer(issuer),
    )?;
    assert!(token.attenuation_proof.is_some());
    validate_delegation_chain_with_trust_root(
        &token.delegation_chain,
        Some(1),
        &anchor,
        &token.issuer,
        token.keys.as_ref(),
    )?;
    token.validate_chain_binding(&anchor)?;
    Ok(token)
}

fn descendant(
    id: &str,
    parent: &ChioScope,
    issuer: &Arc<Keypair>,
    delegator: &PublicKey,
    delegatee: &PublicKey,
    link: DelegationLink,
    aggregate_invocation_budget: Option<AggregateInvocationBudget>,
) -> crate::error::Result<CapabilityToken> {
    let mut body = token_body(id, &issuer.public_key(), delegatee, tool_scope(false));
    body.issued_at = link.timestamp;
    body.delegation_chain = vec![link];
    body.aggregate_invocation_budget = aggregate_invocation_budget;
    sign_narrowed(body, parent, delegator, issuer)
}

// Preserve verifier coverage for proofless scope changes refused at issuance.
// Start with the direct root, retain its family budget and replace the leaf fields.
fn rejected_plain_leaf(
    root: &CapabilityToken,
    issuer: &Arc<Keypair>,
    delegators: &[PublicKey],
    id: &str,
    scope: ChioScope,
    chain: Vec<DelegationLink>,
    issued_at: u64,
) -> crate::error::Result<CapabilityToken> {
    let mut leaf = root.clone();
    leaf.id = id.to_string();
    leaf.subject = chain
        .last()
        .ok_or_else(|| Error::DelegationChainBroken {
            reason: "missing test link".into(),
        })?
        .delegatee;
    leaf.scope = scope;
    leaf.issued_at = issued_at;
    leaf.delegation_chain = chain;
    leaf.keys = Some(delegator_keys(delegators));
    assert!(matches!(
        CapabilityToken::sign_with_keys(leaf.body(), delegator_keys(delegators), &capability_signer(issuer)),
        Err(Error::DelegationChainBroken { reason }) if reason == "plain delegation link 0 does not match token scope hash"
    ));
    resign_outer(&mut leaf, issuer)?;
    assert!(leaf.verify_signature(&issuer.public_key())?);
    Ok(leaf)
}

// Exercise the verifier independently of issuance preflight. This deliberately
// signs only the outer wrapper of a modified, otherwise genuine token.
fn resign_outer(token: &mut CapabilityToken, issuer: &Arc<Keypair>) -> crate::error::Result<()> {
    let body = token.signing_body();
    token.signature =
        crate::crypto::sign_wrapped(&capability_signer(issuer), CHIO_CAPABILITY_SCHEMA, &body)?
            .0
            .signature;
    crate::crypto::verify_wrapped(
        &issuer.public_key(),
        CHIO_CAPABILITY_SCHEMA,
        &body,
        &token.signature,
    )?;
    Ok(())
}

fn resign_root_binding(
    root: &CapabilityToken,
    issuer: &Arc<Keypair>,
    binding_signer: &Arc<Keypair>,
    max_invocations: u32,
    mutate: impl FnOnce(&mut super::aggregate_invocation::AggregateBudgetRootBindingBody),
) -> crate::error::Result<CapabilityToken> {
    let mut body = root.body();
    let budget = body.aggregate_invocation_budget.as_mut().ok_or_else(|| {
        crate::error::Error::AttenuationViolation {
            reason: "root budget missing".to_string(),
        }
    })?;
    let binding =
        budget
            .root_binding
            .as_mut()
            .ok_or_else(|| crate::error::Error::AttenuationViolation {
                reason: "root binding missing".to_string(),
            })?;
    mutate(&mut binding.body);
    budget.max_invocations = max_invocations;
    binding.body.max_invocations = max_invocations;
    *binding =
        AggregateBudgetRootBinding::sign(binding.body.clone(), &capability_signer(binding_signer))?;
    CapabilityToken::sign(body, &capability_signer(issuer))
}

#[derive(Serialize)]
struct LegacyBody<'a> {
    id: &'a str,
    issuer: &'a KeyId,
    subject: &'a KeyId,
    scope: &'a ChioScope,
    issued_at: u64,
    expires_at: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    delegation_chain: &'a Vec<DelegationLink>,
}

#[derive(Serialize)]
struct LegacySigningBody<'a> {
    schema: &'a str,
    #[serde(flatten)]
    body: LegacyBody<'a>,
}

#[test]
fn aggregate_invocation_absent_field_preserves_signing_bytes() -> TestResult {
    let issuer = Keypair::from_seed(&[7_u8; 32]);
    let subject = Keypair::from_seed(&[8_u8; 32]);
    let body = token_body(
        "cap-legacy-bytes",
        &issuer.public_key(),
        &subject.public_key(),
        tool_scope(false),
    );
    let signing = CapabilityTokenSigningBody {
        schema: CHIO_CAPABILITY_SCHEMA.to_string(),
        body: body.clone(),
        caveats: vec![],
        scope_attenuations: None,
        attenuation_proof: None,
        budget_share_bps: None,
    };
    let legacy = LegacySigningBody {
        schema: CHIO_CAPABILITY_SCHEMA,
        body: LegacyBody {
            id: &body.id,
            issuer: &body.issuer,
            subject: &body.subject,
            scope: &body.scope,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            delegation_chain: &body.delegation_chain,
        },
    };

    assert_eq!(
        canonical_json_bytes(&signing)?,
        canonical_json_bytes(&legacy)?
    );
    Ok(())
}

#[test]
fn aggregate_invocation_zero_limit_round_trips_and_verifies() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-zero", &issuer, &subject, 0)?;
    let bytes = canonical_json_bytes(&root)?;
    let decoded: CapabilityToken = serde_json::from_slice(&bytes)?;
    let verified = verify_aggregate_invocation_budget(&decoded, &[issuer.public_key()], None)?
        .ok_or_else(|| std::io::Error::other("aggregate budget missing"))?;

    assert_eq!(verified.max_invocations, 0);
    assert_eq!(verified.scope, AggregateInvocationScope::DelegationFamily);
    Ok(())
}

#[test]
fn aggregate_invocation_capability_scope_rejects_all_delegation_grants() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let tool = tool_scope(true);
    let resource = ChioScope {
        resource_grants: vec![ResourceGrant {
            uri_pattern: "resource://*".to_string(),
            operations: vec![Operation::Read, Operation::Delegate],
        }],
        ..ChioScope::default()
    };
    let prompt = ChioScope {
        prompt_grants: vec![PromptGrant {
            prompt_name: "*".to_string(),
            operations: vec![Operation::Get, Operation::Delegate],
        }],
        ..ChioScope::default()
    };

    for (index, scope) in [tool, resource, prompt].into_iter().enumerate() {
        let mut body = token_body(
            &format!("cap-delegate-{index}"),
            &issuer.public_key(),
            &subject.public_key(),
            scope,
        );
        body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
            scope: AggregateInvocationScope::Capability,
            max_invocations: 1,
            root_binding: None,
        });
        assert!(CapabilityToken::sign(body, &capability_signer(&issuer)).is_err());
    }
}

#[test]
fn aggregate_invocation_family_root_and_descendant_share_owner() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-family", &issuer, &root_subject, 9)?;
    let budget = root.aggregate_invocation_budget.clone();
    let binding = budget
        .as_ref()
        .and_then(|value| value.root_binding.as_ref())
        .ok_or_else(|| std::io::Error::other("root binding missing"))?;
    let link = signed_link(
        &root,
        &root_subject,
        &delegatee.public_key(),
        Some(binding.delegation_marker()?),
    )?;
    let child = descendant(
        "cap-family-child",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        budget,
    )?;
    let root_verified = verify_aggregate_invocation_budget(&root, &[issuer.public_key()], None)?
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let child_verified =
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&root))?
            .ok_or_else(|| std::io::Error::other("child budget missing"))?;

    assert_eq!(root_verified.owner_id, child_verified.owner_id);
    assert_eq!(
        root_verified.max_invocations,
        child_verified.max_invocations
    );
    Ok(())
}

fn signed_delegation_pair(
    issuer: &Arc<Keypair>,
    subject: &Arc<Keypair>,
    family: bool,
) -> crate::error::Result<(CapabilityToken, CapabilityToken)> {
    let delegatee = Keypair::generate().public_key();
    let root = if family {
        signed_family_root("cap-bound-root", issuer, subject, 9)?
    } else {
        CapabilityToken::sign(
            token_body(
                "cap-ordinary-root",
                &issuer.public_key(),
                &subject.public_key(),
                tool_scope(true),
            ),
            &capability_signer(issuer),
        )?
    };
    let marker = root
        .aggregate_invocation_budget
        .as_ref()
        .and_then(|budget| budget.root_binding.as_ref())
        .map(AggregateBudgetRootBinding::delegation_marker)
        .transpose()?;
    let link = signed_link(&root, subject, &delegatee, marker)?;
    let child = descendant(
        "cap-bound-child",
        &root.scope,
        issuer,
        &subject.public_key(),
        &delegatee,
        link,
        root.aggregate_invocation_budget.clone(),
    )?;
    Ok((root, child))
}

fn reject_foreign_proof_parent(family: bool) -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let pins = [issuer.public_key()];
    let (root, child) = signed_delegation_pair(&issuer, &subject, family)?;
    let expected = verify_aggregate_invocation_budget(&root, &pins, None)?;
    assert_eq!(expected.is_some(), family);
    assert_eq!(
        verify_aggregate_invocation_budget(&child, &pins, Some(&root))?,
        expected
    );

    // Recompute a valid witness under a broader, delegable parent. Preserve
    // the actual leaf scope, signed link, family marker and root binding.
    let mut other = tool_scope(true);
    other.grants[0].server_id = "*".to_string();
    let other_hash = scope_hash(&other)?;
    let actual_hash = scope_hash(&tool_scope(true))?;
    assert_ne!(other_hash, actual_hash);
    let mut changed = child.clone();
    let proof = changed
        .attenuation_proof
        .as_mut()
        .ok_or_else(|| std::io::Error::other("missing child proof"))?;
    let mut witness = compute_attenuation_witness(&other, &child.scope)?;
    witness.aggregate_budget = proof.normalized_subset_proof.aggregate_budget.clone();
    proof.parent_scope_hash = other_hash.clone();
    proof.normalized_subset_proof = witness;
    resign_outer(&mut changed, &issuer)?;
    assert!(changed.verify_signature(&pins[0])?);
    assert_eq!(
        canonical_json_bytes(&child.body())?,
        canonical_json_bytes(&changed.body())?
    );
    validate_delegation_chain_with_trust_root(
        &changed.delegation_chain,
        Some(1),
        &actual_hash,
        &changed.issuer,
        changed.keys.as_ref(),
    )?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&changed, &pins, Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == format!(
            "chain-binding violation: attenuation_proof.parent_scope_hash {other_hash} does not match last delegation link scope_hash {actual_hash}"
        )
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_foreign_proof_parent_without_budget() -> TestResult {
    reject_foreign_proof_parent(false)
}

#[test]
fn aggregate_invocation_rejects_foreign_proof_parent_with_family_budget() -> TestResult {
    reject_foreign_proof_parent(true)
}

#[test]
fn aggregate_invocation_checks_declared_expiry_on_direct_and_inherited_family() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let pins = [issuer.public_key()];
    let (root, child) = signed_delegation_pair(&issuer, &subject, true)?;
    let mut parent = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: root.body(),
            caveats: vec![],
            scope_attenuations: vec![Attenuation::ShortenExpiry {
                new_expires_at: root.expires_at,
            }],
            attenuation_proof: AttenuationProof {
                parent_scope_hash: scope_hash(&tool_scope(true))?,
                child_scope_hash: scope_hash(&root.scope)?,
                normalized_subset_proof: compute_attenuation_witness(
                    &tool_scope(true),
                    &root.scope,
                )?,
            },
            budget_share_bps: None,
        },
        &capability_signer(&issuer),
    )?;
    let owner = verify_aggregate_invocation_budget(&parent, &pins, None)?;
    assert!(owner.is_some());
    assert_eq!(
        verify_aggregate_invocation_budget(&child, &pins, Some(&parent))?,
        owner
    );

    // Only the declaration changes. The signed family still expires at
    // 1000 and the existing child link remains valid at 200.
    parent.scope_attenuations = Some(vec![Attenuation::ShortenExpiry {
        new_expires_at: 150,
    }]);
    resign_outer(&mut parent, &issuer)?;
    assert!(parent.verify_signature(&pins[0])?);
    for admission in [
        verify_aggregate_invocation_budget(&parent, &pins, None),
        verify_aggregate_invocation_budget(&child, &pins, Some(&parent)),
    ] {
        assert!(matches!(
            admission,
            Err(Error::AttenuationViolation { reason })
                if reason == "declared ShortenExpiry step (150) is not reflected in the child; child expires_at 1000 is later than the declared bound"
        ));
    }
    Ok(())
}

fn check_first_hop_declarations(family: bool) -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let pins = [issuer.public_key()];
    let (root, child) = signed_delegation_pair(&issuer, &subject, family)?;
    let expected = verify_aggregate_invocation_budget(&root, &pins, None)?;
    assert_eq!(expected.is_some(), family);
    assert_eq!(
        verify_aggregate_invocation_budget(&child, &pins, Some(&root))?,
        expected
    );

    let signed_link_with = |step| {
        let mut link = child.delegation_chain[0].body();
        link.attenuations = vec![step];
        DelegationLink::sign(link, &subject_signer(&subject))
    };
    let expiry = |new_expires_at| Attenuation::ShortenExpiry { new_expires_at };
    // A genuine issuance can honor distinct, simultaneous reductions.
    let mut body = child.body();
    body.expires_at = 900;
    body.delegation_chain[0] = signed_link_with(Attenuation::RemoveOperation {
        server_id: "server".to_string(),
        tool_name: "tool".to_string(),
        operation: Operation::Delegate,
    })?;
    let reflected = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![expiry(900)],
            attenuation_proof: child
                .attenuation_proof
                .clone()
                .ok_or_else(|| std::io::Error::other("missing child proof"))?,
            budget_share_bps: None,
        },
        delegator_keys(&[subject.public_key()]),
        &capability_signer(&issuer),
    )?;
    assert_eq!(
        verify_aggregate_invocation_budget(&reflected, &pins, Some(&root))?,
        expected
    );

    // 250 narrows the root but conflicts with the leaf. 1001 is reflected
    // by the leaf but would extend the authenticated parent's lifetime.
    for (bound, expected_reason) in [
        (250, "declared ShortenExpiry step (250) is not reflected in the child; child expires_at 1000 is later than the declared bound"),
        (1_001, "attenuation step extends expiry to 1001, beyond parent expires_at 1000"),
    ] {
        for on_link in [false, true] {
            let mut changed = child.clone();
            if on_link {
                changed.delegation_chain[0] = signed_link_with(expiry(bound))?;
            } else {
                changed.scope_attenuations = Some(vec![expiry(bound)]);
            }
            resign_outer(&mut changed, &issuer)?;
            assert!(changed.delegation_chain[0].verify_signature(&subject.public_key())?);
            assert!(changed.verify_signature(&pins[0])?);
            assert_eq!(changed.attenuation_proof, child.attenuation_proof);
            assert!(matches!(
                verify_aggregate_invocation_budget(&changed, &pins, Some(&root)),
                Err(Error::AttenuationViolation { reason }) if reason == expected_reason
            ));
        }
    }
    Ok(())
}

#[test]
fn aggregate_invocation_checks_link_and_leaf_declarations_without_budget() -> TestResult {
    check_first_hop_declarations(false)
}

#[test]
fn aggregate_invocation_checks_link_and_leaf_declarations_with_family_budget() -> TestResult {
    check_first_hop_declarations(true)
}

#[test]
fn aggregate_invocation_rejects_widened_or_predated_descendant() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-descendant-bounds", &issuer, &root_subject, 9)?;
    let budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;

    let widened_link = signed_link(
        &root,
        &root_subject,
        &delegatee.public_key(),
        Some(marker.clone()),
    )?;
    let mut widened_scope = tool_scope(false);
    widened_scope.grants[0].server_id = "*".to_string();
    let widened = rejected_plain_leaf(
        &root,
        &issuer,
        &[root_subject.public_key()],
        "cap-widened-descendant",
        widened_scope,
        vec![widened_link],
        200,
    )?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&widened, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "child scope is not a subset of parent scope"
    ));

    let predating_link = signed_link(&root, &root_subject, &delegatee.public_key(), Some(marker))?;
    let mut predating = descendant(
        "cap-predating-descendant",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        predating_link,
        Some(budget),
    )?;
    predating.issued_at -= 1;
    assert!(matches!(CapabilityToken::sign_with_keys(
        predating.body(), delegator_keys(&[root_subject.public_key()]), &capability_signer(&issuer),
    ), Err(Error::DelegationChainBroken { reason }) if reason == "token issuance precedes final delegation link"));
    resign_outer(&mut predating, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&predating, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegated capability was issued before its final delegation link"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_authenticates_ordinary_root_delegation_bounds() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign(
        token_body(
            "cap-ordinary-root",
            &issuer.public_key(),
            &root_subject.public_key(),
            tool_scope(true),
        ),
        &capability_signer(&issuer),
    )?;

    let widened_link = signed_link(&root, &root_subject, &delegatee.public_key(), None)?;
    let mut widened_scope = tool_scope(false);
    widened_scope.grants[0].server_id = "*".to_string();
    let widened = rejected_plain_leaf(
        &root,
        &issuer,
        &[root_subject.public_key()],
        "cap-ordinary-widened",
        widened_scope,
        vec![widened_link],
        200,
    )?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&widened, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "child scope is not a subset of parent scope"
    ));

    let nondelegable_root = CapabilityToken::sign(
        token_body(
            "cap-ordinary-nondelegable-root",
            &issuer.public_key(),
            &root_subject.public_key(),
            tool_scope(false),
        ),
        &capability_signer(&issuer),
    )?;
    let unauthorized_link = signed_link(
        &nondelegable_root,
        &root_subject,
        &delegatee.public_key(),
        None,
    )?;
    // Issuance refuses even a proofless, unchanged Invoke-only hop. Use
    // the real signed link and an independently signed envelope for admission.
    let mut unauthorized = nondelegable_root.clone();
    unauthorized.id = "cap-ordinary-unauthorized".to_string();
    unauthorized.subject = unauthorized_link.delegatee;
    unauthorized.issued_at = unauthorized_link.timestamp;
    unauthorized.delegation_chain = vec![unauthorized_link];
    unauthorized.keys = Some(delegator_keys(&[root_subject.public_key()]));
    assert!(matches!(
        CapabilityToken::sign_with_keys(
            unauthorized.body(),
            delegator_keys(&[root_subject.public_key()]),
            &capability_signer(&issuer),
        ),
        Err(Error::AttenuationViolation { reason }) if reason == "parent capability scope does not authorize delegation"
    ));
    resign_outer(&mut unauthorized, &issuer)?;
    assert!(unauthorized.verify_signature(&issuer.public_key())?);
    assert!(unauthorized.delegation_chain[0].verify_signature(&root_subject.public_key())?);
    assert!(unauthorized.attenuation_proof.is_none());
    assert!(matches!(
        verify_aggregate_invocation_budget(&unauthorized, &[issuer.public_key()], Some(&nondelegable_root)),
        Err(Error::AttenuationViolation { reason }) if reason == "parent capability scope does not authorize delegation"
    ));

    let overlong_link = signed_link(&root, &root_subject, &delegatee.public_key(), None)?;
    let mut overlong = descendant(
        "cap-ordinary-overlong",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        overlong_link,
        None,
    )?;
    assert!(
        verify_aggregate_invocation_budget(&overlong, &[issuer.public_key()], Some(&root))?
            .is_none()
    );
    overlong.expires_at = root.expires_at.saturating_add(1);
    resign_outer(&mut overlong, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&overlong, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegated capability expires after its authenticated root"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_root_evidence_detects_first_hop_omission() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-omission", &issuer, &root_subject, 4)?;
    let link = signed_link(&root, &root_subject, &delegatee.public_key(), None)?;
    let child = descendant(
        "cap-omission-child",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        None,
    )?;

    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegated capability omitted its family aggregate budget"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_descendant_maximum_changes_and_scope_conversion() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-immutable", &issuer, &root_subject, 4)?;
    let root_budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = root_budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;

    for changed_max in [3_u32, 5_u32] {
        let mut changed = root_budget.clone();
        changed.max_invocations = changed_max;
        let link = signed_link(
            &root,
            &root_subject,
            &delegatee.public_key(),
            Some(marker.clone()),
        )?;
        let child = descendant(
            &format!("cap-max-{changed_max}"),
            &root.scope,
            &issuer,
            &root_subject.public_key(),
            &delegatee.public_key(),
            link,
            Some(changed),
        );
        assert!(
            matches!(child, Err(Error::AttenuationViolation { reason }) if reason == "aggregate budget maximum does not match its root binding")
        );
    }

    let link = signed_link(&root, &root_subject, &delegatee.public_key(), Some(marker))?;
    let converted = descendant(
        "cap-converted",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        Some(AggregateInvocationBudget {
            scope: AggregateInvocationScope::Capability,
            max_invocations: 4,
            root_binding: None,
        }),
    );
    assert!(
        matches!(converted, Err(Error::AttenuationViolation { reason }) if reason == "capability without a family budget carries aggregate delegation evidence")
    );
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_family_creation_below_unbound_root() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root_body = token_body(
        "cap-unbound",
        &issuer.public_key(),
        &root_subject.public_key(),
        tool_scope(true),
    );
    let unbound_root = CapabilityToken::sign(root_body.clone(), &capability_signer(&issuer))?;
    let bound_root =
        CapabilityToken::sign_aggregate_family_root(root_body, 5, &capability_signer(&issuer))?;
    let budget = bound_root.aggregate_invocation_budget.clone();
    let binding = budget
        .as_ref()
        .and_then(|value| value.root_binding.as_ref())
        .ok_or_else(|| std::io::Error::other("root binding missing"))?;
    let link = signed_link(
        &unbound_root,
        &root_subject,
        &delegatee.public_key(),
        Some(binding.delegation_marker()?),
    )?;
    let child = descendant(
        "cap-created-family",
        &unbound_root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        budget,
    )?;

    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&unbound_root)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegated capability created an aggregate family below an unbound root"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_changed_maximum_and_binding_graft() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let first_subject = Arc::new(Keypair::generate());
    let second_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let first = signed_family_root("cap-first", &issuer, &first_subject, 3)?;
    let second = signed_family_root("cap-second", &issuer, &second_subject, 3)?;
    let mut changed = first
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = changed
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;
    let link = signed_link(
        &second,
        &second_subject,
        &delegatee.public_key(),
        Some(marker),
    )?;
    changed.max_invocations = 2;
    assert!(matches!(descendant(
        "cap-changed-maximum",
        &second.scope,
        &issuer,
        &second_subject.public_key(),
        &delegatee.public_key(),
        link.clone(),
        Some(changed),
    ), Err(Error::AttenuationViolation { reason }) if reason == "aggregate budget maximum does not match its root binding"));
    let child = descendant(
        "cap-grafted",
        &second.scope,
        &issuer,
        &second_subject.public_key(),
        &delegatee.public_key(),
        link,
        first.aggregate_invocation_budget.clone(),
    )?;

    // The link originates at second. Only the carried binding comes from first.
    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&second)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegated capability changed its family aggregate budget"
    ));
    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&first)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegation chain does not originate from the authenticated root token"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_forged_root_fields() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-forged", &issuer, &subject, 6)?;
    let mut body = root.body();
    let budget = body
        .aggregate_invocation_budget
        .as_mut()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let binding = budget
        .root_binding
        .as_mut()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?;
    binding.body.root_subject = Keypair::generate().public_key().id();
    *binding = AggregateBudgetRootBinding::sign(binding.body.clone(), &capability_signer(&issuer))?;
    assert!(CapabilityToken::sign(body, &capability_signer(&issuer)).is_err());
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_each_changed_root_commitment_field() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-root-fields", &issuer, &subject, 6)?;
    let wrong_issuer = Arc::new(Keypair::generate());
    let forged = [
        resign_root_binding(&root, &issuer, &issuer, 6, |body| {
            body.root_capability_id = "cap-other".to_string();
        }),
        resign_root_binding(&root, &issuer, &issuer, 6, |body| {
            body.root_capability_hash = "00".repeat(32);
        }),
        resign_root_binding(&root, &issuer, &issuer, 6, |body| {
            body.root_subject = Keypair::generate().public_key().id();
        }),
        resign_root_binding(&root, &issuer, &issuer, 6, |body| {
            body.root_expires_at = body.root_expires_at.saturating_sub(1);
        }),
        resign_root_binding(&root, &issuer, &issuer, 6, |body| {
            body.root_scope_hash = "11".repeat(32);
        }),
        resign_root_binding(&root, &issuer, &issuer, 5, |_| {}),
    ];
    for result in forged {
        assert!(result.is_err());
    }
    assert!(
        resign_root_binding(&root, &issuer, &wrong_issuer, 6, |body| body.root_issuer =
            wrong_issuer.public_key().id(),)
        .is_err()
    );
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_wrong_root_binding_signature() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let mut root = signed_family_root("cap-root-signature", &issuer, &subject, 6)?;
    let other = signed_family_root(
        "cap-other-signature",
        &issuer,
        &Arc::new(Keypair::generate()),
        6,
    )?;
    let other_signature = other
        .aggregate_invocation_budget
        .as_ref()
        .and_then(|budget| budget.root_binding.as_ref())
        .ok_or_else(|| std::io::Error::other("other root binding missing"))?
        .signature
        .clone();
    root.aggregate_invocation_budget
        .as_mut()
        .and_then(|budget| budget.root_binding.as_mut())
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .signature = other_signature;
    assert!(matches!(
        CapabilityToken::sign(root.body(), &capability_signer(&issuer)),
        Err(Error::SignatureVerificationFailed)
    ));
    resign_outer(&mut root, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&root, &[issuer.public_key()], None),
        Err(Error::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_untrusted_root_and_tampered_chain() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-chain", &issuer, &root_subject, 6)?;
    assert!(verify_aggregate_invocation_budget(&root, &[], None).is_err());

    let budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;
    let link = signed_link(&root, &root_subject, &delegatee.public_key(), Some(marker))?;
    let mut child = descendant(
        "cap-chain-child",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        Some(budget),
    )?;
    child.delegation_chain[0].capability_id = "cap-tampered".to_string();
    assert!(matches!(CapabilityToken::sign_with_keys(
        child.body(), delegator_keys(&[root_subject.public_key()]), &capability_signer(&issuer),
    ), Err(Error::DelegationChainBroken { reason }) if reason == "signature invalid at link index 0"));
    resign_outer(&mut child, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &[issuer.public_key()], Some(&root)),
        Err(Error::DelegationChainBroken { reason }) if reason == "signature invalid at link index 0"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_untrusted_leaf_and_final_subject_mismatch() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let wrong_subject = Arc::new(Keypair::generate());
    let rogue_issuer = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-leaf-root", &issuer, &root_subject, 6)?;
    let budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;
    let link = signed_link(
        &root,
        &root_subject,
        &delegatee.public_key(),
        Some(marker.clone()),
    )?;
    let mut mismatched = descendant(
        "cap-subject-mismatch",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        Some(budget.clone()),
    )?;
    mismatched.subject = wrong_subject.public_key().id();
    assert!(matches!(CapabilityToken::sign_with_keys(
        mismatched.body(), delegator_keys(&[root_subject.public_key()]), &capability_signer(&issuer),
    ), Err(Error::DelegationChainBroken { reason }) if reason == "final delegatee does not match token subject"));
    resign_outer(&mut mismatched, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&mismatched, &[issuer.public_key()], Some(&root)),
        Err(Error::AttenuationViolation { reason }) if reason == "delegation chain final delegatee does not match capability subject"
    ));

    let rogue_link = signed_link(&root, &root_subject, &delegatee.public_key(), Some(marker))?;
    // Normal issuance rejects the root binding under the rogue issuer.
    assert!(matches!(
        descendant(
            "cap-untrusted-leaf",
            &root.scope,
            &rogue_issuer,
            &root_subject.public_key(),
            &delegatee.public_key(),
            rogue_link.clone(),
            Some(budget.clone())
        ),
        Err(Error::SignerKeyMismatch)
    ));
    // Also exercise verifier rejection with a real signature from that issuer.
    let mut untrusted = descendant(
        "cap-untrusted-leaf",
        &root.scope,
        &issuer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        rogue_link,
        Some(budget),
    )?;
    untrusted.issuer = rogue_issuer.public_key().id();
    untrusted.signature = crate::crypto::sign_wrapped_bytes(
        &capability_signer(&rogue_issuer),
        CHIO_CAPABILITY_SCHEMA,
        &crate::canonical::CanonicalBytes::from_serializable(&untrusted.signing_body())?,
    )?
    .signature;
    assert!(
        verify_aggregate_invocation_budget(&untrusted, &[issuer.public_key()], Some(&root),)
            .is_err()
    );
    Ok(())
}

#[test]
fn aggregate_invocation_plain_body_signature_is_refused() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let mut body = token_body(
        "cap-no-fallback",
        &issuer.public_key(),
        &subject.public_key(),
        tool_scope(false),
    );
    body.aggregate_invocation_budget = Some(AggregateInvocationBudget {
        scope: AggregateInvocationScope::Capability,
        max_invocations: 2,
        root_binding: None,
    });
    let signature = crate::crypto::sign_wrapped_bytes(
        &capability_signer(&issuer),
        CHIO_CAPABILITY_SCHEMA,
        &crate::canonical::CanonicalBytes::from_serializable(&body)?,
    )?
    .signature;
    let token = CapabilityToken {
        schema: CHIO_CAPABILITY_SCHEMA.to_string(),
        id: body.id,
        issuer: body.issuer,
        subject: body.subject,
        scope: body.scope,
        issued_at: body.issued_at,
        expires_at: body.expires_at,
        delegation_chain: body.delegation_chain,
        aggregate_invocation_budget: body.aggregate_invocation_budget,
        caveats: vec![],
        scope_attenuations: None,
        attenuation_proof: None,
        budget_share_bps: None,
        keys: None,
        signature,
    };

    assert!(!token.verify_signature(&issuer.public_key())?);
    Ok(())
}

#[test]
fn aggregate_invocation_nested_shapes_reject_unknown_fields() -> TestResult {
    let value = serde_json::json!({
        "scope": "capability",
        "max_invocations": 1,
        "rogue": true
    });
    let parsed: core::result::Result<AggregateInvocationBudget, _> = serde_json::from_value(value);
    assert!(parsed.is_err());
    Ok(())
}

#[test]
fn aggregate_invocation_signer_binding_survives_root_round_trip() -> TestResult {
    let signer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign_aggregate_family_root(
        token_body(
            "cap-signer-root",
            &signer.public_key(),
            &root_subject.public_key(),
            tool_scope(true),
        ),
        8,
        &capability_signer(&signer),
    )?;
    let round_trip_root: CapabilityToken = serde_json::from_slice(&canonical_json_bytes(&root)?)?;
    let budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;
    let link = signed_link(
        &round_trip_root,
        &root_subject,
        &delegatee.public_key(),
        Some(marker),
    )?;
    let child = descendant(
        "cap-signer-child",
        &round_trip_root.scope,
        &signer,
        &root_subject.public_key(),
        &delegatee.public_key(),
        link,
        Some(budget),
    )?;

    assert!(verify_aggregate_invocation_budget(
        &child,
        &[signer.public_key()],
        Some(&round_trip_root),
    )?
    .is_some());
    Ok(())
}

#[test]
fn aggregate_invocation_root_helper_rejects_delegated_body() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign(
        token_body(
            "cap-helper-parent",
            &issuer.public_key(),
            &root_subject.public_key(),
            tool_scope(true),
        ),
        &capability_signer(&issuer),
    )?;
    let link = signed_link(&root, &root_subject, &delegatee.public_key(), None)?;
    let mut body = token_body(
        "cap-helper-child",
        &issuer.public_key(),
        &delegatee.public_key(),
        tool_scope(false),
    );
    body.delegation_chain = vec![link];

    assert!(
        CapabilityToken::sign_aggregate_family_root(body, 1, &capability_signer(&issuer)).is_err()
    );
    Ok(())
}

#[test]
fn aggregate_invocation_rejects_multi_hop_scope_pivot_and_intermediate_predating() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let intermediate = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let mut root_body = token_body(
        "cap-multi-root",
        &issuer.public_key(),
        &root_subject.public_key(),
        tool_scope(true),
    );
    root_body.scope.grants[0].server_id = "*".to_string();
    let trusted_scope_hash = scope_hash(&root_body.scope)?;
    let root =
        CapabilityToken::sign_aggregate_family_root(root_body, 7, &capability_signer(&issuer))?;
    let budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("root budget missing"))?;
    let marker = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .delegation_marker()?;
    let mut intermediate_scope = tool_scope(true);
    intermediate_scope.grants[0].server_id = "server-a".to_string();
    let first_receipt = delegate(
        DelegationParent {
            token: &root,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &intermediate_scope,
        &subject_signer(&root_subject),
        &intermediate.public_key(),
        ScopeAttenuation::empty(),
        200,
        [3_u8; 16],
    )?;
    let mut intermediate_body = token_body(
        "cap-intermediate",
        &issuer.public_key(),
        &intermediate.public_key(),
        intermediate_scope.clone(),
    );
    intermediate_body.issued_at = 250;
    intermediate_body.delegation_chain = first_receipt.complete_chain();
    intermediate_body.aggregate_invocation_budget = Some(budget);
    let intermediate_token = sign_narrowed(
        intermediate_body,
        &root.scope,
        &root_subject.public_key(),
        &issuer,
    )?;
    assert!(verify_aggregate_invocation_budget(
        &intermediate_token,
        &[issuer.public_key()],
        Some(&root)
    )?
    .is_some());

    let make_leaf =
        |id: &str, mut scope: ChioScope, timestamp: u64| -> crate::error::Result<CapabilityToken> {
            let second = DelegationLink::sign(
                DelegationLinkBody {
                    capability_id: intermediate_token.id.clone(),
                    delegator: intermediate.public_key().id(),
                    delegatee: delegatee.public_key().id(),
                    attenuations: vec![],
                    timestamp,
                    scope_hash: scope_hash(&intermediate_token.scope)?,
                    aggregate_budget: Some(marker.clone()),
                    cumulative_approval: None,
                },
                &subject_signer(&intermediate),
            )?;
            scope.grants[0]
                .operations
                .retain(|op| op != &Operation::Delegate);
            let chain = intermediate_token
                .delegation_chain
                .iter()
                .cloned()
                .chain(core::iter::once(second))
                .collect();
            rejected_plain_leaf(
                &root,
                &issuer,
                &[root_subject.public_key(), intermediate.public_key()],
                id,
                scope,
                chain,
                300,
            )
        };

    let mut pivot_scope = tool_scope(false);
    pivot_scope.grants[0].server_id = "server-b".to_string();
    let pivot = make_leaf("cap-multi-pivot", pivot_scope, 275)?;
    let chronology = make_leaf(
        "cap-multi-chronology",
        intermediate_scope,
        intermediate_token.issued_at.saturating_sub(1),
    )?;

    for leaf in [&pivot, &chronology] {
        let error =
            match verify_aggregate_invocation_budget(leaf, &[issuer.public_key()], Some(&root)) {
                Err(error) => error,
                Ok(_) => {
                    return Err(std::io::Error::other(
                        "multi-hop aggregate family did not fail closed",
                    )
                    .into());
                }
            };
        assert!(error.to_string().contains("per-hop signed child-scope"));
    }
    Ok(())
}

#[test]
fn aggregate_invocation_delegate_projects_marker_across_hops() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let intermediate = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let trusted_scope_hash = scope_hash(&tool_scope(true))?;
    let root = signed_family_root("cap-delegate-root", &issuer, &root_subject, 7)?;
    let first = delegate(
        DelegationParent {
            token: &root,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &tool_scope(true),
        &subject_signer(&root_subject),
        &intermediate.public_key(),
        ScopeAttenuation::empty(),
        200,
        [1_u8; 16],
    )?;
    assert_eq!(first.aggregate_budget, first.link.aggregate_budget);
    assert!(first.aggregate_budget.is_some());
    first.canonical_bytes()?;

    let mut intermediate_body = token_body(
        "cap-delegate-intermediate",
        &issuer.public_key(),
        &intermediate.public_key(),
        tool_scope(true),
    );
    intermediate_body.issued_at = first.link.timestamp;
    intermediate_body.delegation_chain = first.complete_chain();
    intermediate_body.aggregate_invocation_budget = root.aggregate_invocation_budget.clone();
    let intermediate_token = CapabilityToken::sign_with_keys(
        intermediate_body,
        delegator_keys(&[root_subject.public_key()]),
        &capability_signer(&issuer),
    )?;
    let second = delegate(
        DelegationParent {
            token: &intermediate_token,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &tool_scope(true),
        &subject_signer(&intermediate),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        300,
        [2_u8; 16],
    )?;

    assert!(first.link.attenuations.is_empty());
    assert!(second.link.attenuations.is_empty());
    assert_eq!(first.link.scope_hash, trusted_scope_hash);
    assert_eq!(second.link.scope_hash, trusted_scope_hash);
    assert_eq!(second.aggregate_budget, first.aggregate_budget);
    assert_eq!(second.aggregate_budget, second.link.aggregate_budget);
    second.canonical_bytes()?;
    Ok(())
}

#[test]
fn aggregate_invocation_all_nested_shapes_reject_unknown_fields() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root = signed_family_root(
        "cap-strict-shapes",
        &issuer,
        &Arc::new(Keypair::generate()),
        2,
    )?;
    let binding = root
        .aggregate_invocation_budget
        .as_ref()
        .and_then(|budget| budget.root_binding.as_ref())
        .ok_or_else(|| std::io::Error::other("root binding missing"))?;
    let marker = binding.delegation_marker()?;

    let mut binding_body = serde_json::to_value(&binding.body)?;
    binding_body
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("binding body is not an object"))?
        .insert("rogue".to_string(), serde_json::Value::Bool(true));
    let mut binding_value = serde_json::to_value(binding)?;
    binding_value
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("binding is not an object"))?
        .insert("rogue".to_string(), serde_json::Value::Bool(true));
    let mut marker_value = serde_json::to_value(marker)?;
    marker_value
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("marker is not an object"))?
        .insert("rogue".to_string(), serde_json::Value::Bool(true));

    assert!(
        serde_json::from_value::<super::aggregate_invocation::AggregateBudgetRootBindingBody>(
            binding_body
        )
        .is_err()
    );
    assert!(serde_json::from_value::<AggregateBudgetRootBinding>(binding_value).is_err());
    assert!(
        serde_json::from_value::<super::aggregate_invocation::AggregateBudgetDelegationMarker>(
            marker_value
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn identical_aggregate_root_bindings_signed_twice_share_one_marker() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-resigned-root", &issuer, &subject, 4)?;
    let body = root
        .aggregate_invocation_budget
        .as_ref()
        .and_then(|budget| budget.root_binding.as_ref())
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .body
        .clone();
    let first = AggregateBudgetRootBinding::sign(body.clone(), &capability_signer(&issuer))?;
    let second = AggregateBudgetRootBinding::sign(body, &capability_signer(&issuer))?;
    assert_ne!(first.signature, second.signature);
    assert!(first.verify_signature(&issuer.public_key())?);
    assert!(second.verify_signature(&issuer.public_key())?);
    assert_eq!(first.digest()?, second.digest()?);
    assert_eq!(first.delegation_marker()?, second.delegation_marker()?);

    let mut body = root.body();
    let budget = body
        .aggregate_invocation_budget
        .as_mut()
        .ok_or_else(|| std::io::Error::other("missing root budget"))?;
    budget.root_binding = Some(first.clone());
    let root = CapabilityToken::sign(body, &capability_signer(&issuer))?;
    let delegatee = Keypair::generate().public_key();
    let link = signed_link(
        &root,
        &subject,
        &delegatee,
        Some(first.delegation_marker()?),
    )?;
    let mut child_budget = root
        .aggregate_invocation_budget
        .clone()
        .ok_or_else(|| std::io::Error::other("missing child budget"))?;
    child_budget.root_binding = Some(second);
    let mut child = descendant(
        "cap-resigned-child",
        &root.scope,
        &issuer,
        &subject.public_key(),
        &delegatee,
        link,
        Some(child_budget),
    )?;
    let pins = [issuer.public_key()];
    let owner = verify_aggregate_invocation_budget(&root, &pins, None)?
        .ok_or_else(|| std::io::Error::other("missing verified root"))?;
    let inherited = verify_aggregate_invocation_budget(&child, &pins, Some(&root))?
        .ok_or_else(|| std::io::Error::other("missing verified child"))?;
    assert_eq!(owner.owner_id, inherited.owner_id);
    assert_eq!(owner.root_binding_digest, Some(first.digest()?));
    assert_eq!(owner.root_binding_digest, inherited.root_binding_digest);
    assert_eq!(owner.max_invocations, inherited.max_invocations);

    // The body still matches. A valid root copy cannot authenticate the child's copy.
    let binding = child
        .aggregate_invocation_budget
        .as_mut()
        .and_then(|budget| budget.root_binding.as_mut())
        .ok_or_else(|| std::io::Error::other("missing child binding"))?;
    binding.signature = root.signature.clone();
    assert!(!binding.verify_signature(&pins[0])?);
    resign_outer(&mut child, &issuer)?;
    assert!(matches!(
        verify_aggregate_invocation_budget(&child, &pins, Some(&root)),
        Err(Error::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_binding_requires_capability_role_and_one_pinned_issuer() -> TestResult {
    use crate::crypto::AuthorityRole;
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-map-root", &issuer, &subject, 4)?;
    let budget = root
        .aggregate_invocation_budget
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing budget"))?;
    let bound = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing binding"))?;
    let pin = issuer.public_key();
    let wrong = subject.public_key();
    assert_eq!(bound.body.root_issuer, pin.id());
    assert_eq!(bound.body.root_subject, wrong.id());
    assert!(bound.verify_signature(&pin)?);
    assert!(matches!(
        bound.verify_signature(&wrong),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        AggregateBudgetRootBinding::sign(bound.body.clone(), &subject_signer(&issuer)),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Subject
        })
    ));
    assert!(matches!(
        AggregateBudgetRootBinding::sign(bound.body.clone(), &capability_signer(&subject)),
        Err(Error::SignerKeyMismatch)
    ));
    let mut edited = bound.clone();
    edited.body.root_expires_at += 1;
    assert!(!edited.verify_signature(&pin)?);
    let ambiguous = verify_aggregate_invocation_budget(&root, &[pin, wrong], None);
    assert!(matches!(
        ambiguous,
        Err(Error::AttenuationViolation { reason })
            if reason == "expected exactly one resolved capability issuer"
    ));
    Ok(())
}

#[test]
fn aggregate_invocation_binding_requires_closed_object_forms() -> TestResult {
    use serde_json::{json, Value};
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-map-root", &issuer, &subject, 4)?;
    let budget = root
        .aggregate_invocation_budget
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing budget"))?;
    let bound = budget
        .root_binding
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing binding"))?;
    let wire = serde_json::to_value(bound)?;
    let decoded: AggregateBudgetRootBinding = serde_json::from_value(wire.clone())?;
    assert_eq!(&decoded, bound);
    assert!(decoded.verify_signature(&issuer.public_key())?);
    let body = &wire["body"];
    assert_eq!(body["root_issuer"], issuer.public_key().id().to_hex());
    assert_eq!(body["root_subject"], subject.public_key().id().to_hex());
    let mut extra = wire.clone();
    extra["keys"] = json!({});
    let mut extra_body = wire.clone();
    extra_body["body"]["signature"] = wire["signature"].clone();
    let mut carried = wire.clone();
    carried["body"]["root_issuer"] = json!(issuer.public_key().to_text());
    let mut carried_subject = wire.clone();
    carried_subject["body"]["root_subject"] = json!(subject.public_key().to_text());
    let mut sequence = wire.clone();
    sequence["body"] = json!([
        body["schema"],
        body["root_capability_id"],
        body["root_capability_hash"],
        body["root_issuer"],
        body["root_subject"],
        body["max_invocations"],
        body["root_expires_at"],
        body["root_scope_hash"]
    ]);
    for malformed in [
        json!([body, wire["signature"]]),
        sequence,
        extra,
        extra_body,
        carried,
        carried_subject,
    ] {
        assert!(
            matches!(serde_json::from_value::<AggregateBudgetRootBinding>(malformed), Err(error) if error.is_data())
        );
    }
    let duplicate = format!(
        r#"{{"body":{0},"signature":{1},"body":{0}}}"#,
        body, wire["signature"]
    );
    assert!(
        matches!(serde_json::from_str::<AggregateBudgetRootBinding>(&duplicate), Err(error) if error.is_data())
    );
    use super::aggregate_invocation::AggregateBudgetDelegationMarker;
    let marker = bound.delegation_marker()?;
    let round_trip: AggregateBudgetDelegationMarker =
        serde_json::from_value(serde_json::to_value(&marker)?)?;
    assert_eq!(round_trip, marker);
    let marker_seq = json!([marker.root_binding_digest, marker.max_invocations]);
    assert!(
        matches!(serde_json::from_value::<AggregateBudgetDelegationMarker>(marker_seq),Err(error) if error.is_data())
    );
    let budget_seq = json!([budget.scope, budget.max_invocations, bound]);
    let explicit_null =
        json!({"scope":"capability","max_invocations":4,"root_binding":Value::Null});
    for malformed in [budget_seq, explicit_null] {
        assert!(
            matches!(serde_json::from_value::<AggregateInvocationBudget>(malformed),Err(error) if error.is_data())
        );
    }
    Ok(())
}

#[test]
fn aggregate_invocation_scope_requires_a_string() -> TestResult {
    use serde_json::json;
    for scope in [
        AggregateInvocationScope::Capability,
        AggregateInvocationScope::DelegationFamily,
    ] {
        let name = match scope {
            AggregateInvocationScope::Capability => "capability",
            AggregateInvocationScope::DelegationFamily => "delegation_family",
        };
        let valid = json!({"scope":name,"max_invocations":4});
        assert_eq!(
            serde_json::from_slice::<AggregateInvocationBudget>(&serde_json::to_vec(&valid)?)?
                .scope,
            scope
        );
        assert_eq!(
            serde_json::from_value::<AggregateInvocationBudget>(valid)?.scope,
            scope
        );
        for malformed in [
            json!("unknown"),
            json!({(name): null}),
            json!([name]),
            json!(null),
            json!(0),
            json!(false),
        ] {
            let budget = json!({"scope":malformed,"max_invocations":4});
            assert!(
                matches!(serde_json::from_slice::<AggregateInvocationScope>(&serde_json::to_vec(&malformed)?), Err(error) if error.is_data())
            );
            assert!(
                matches!(serde_json::from_value::<AggregateInvocationScope>(malformed), Err(error) if error.is_data())
            );
            assert!(
                matches!(serde_json::from_slice::<AggregateInvocationBudget>(&serde_json::to_vec(&budget)?), Err(error) if error.is_data())
            );
            assert!(
                matches!(serde_json::from_value::<AggregateInvocationBudget>(budget), Err(error) if error.is_data())
            );
        }
    }
    Ok(())
}

#[test]
fn aggregate_invocation_standalone_root_rejects_empty_id_and_malformed_hashes() -> TestResult {
    use super::aggregate_invocation::{
        AggregateBudgetRootBindingBody, AGGREGATE_BUDGET_ROOT_SCHEMA,
    };
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = signed_family_root("cap-standalone", &issuer, &subject, 4)?;
    let binding = root
        .aggregate_invocation_budget
        .and_then(|budget| budget.root_binding)
        .ok_or_else(|| std::io::Error::other("missing root binding"))?;
    let signer = capability_signer(&issuer);
    let pin = issuer.public_key();
    assert!(binding.verify_signature(&pin)?);
    let reject = |body: AggregateBudgetRootBindingBody, expected: &str| -> TestResult {
        assert!(
            matches!(AggregateBudgetRootBinding::sign(body.clone(), &signer), Err(Error::AttenuationViolation { reason }) if reason == expected)
        );
        // A real signature over the malformed body isolates standalone shape validation.
        let signature = crate::crypto::sign_wrapped(&signer, AGGREGATE_BUDGET_ROOT_SCHEMA, &body)?
            .0
            .signature;
        crate::crypto::verify_wrapped(&pin, AGGREGATE_BUDGET_ROOT_SCHEMA, &body, &signature)?;
        let malformed = AggregateBudgetRootBinding { body, signature };
        assert!(
            matches!(malformed.verify_signature(&pin), Err(Error::AttenuationViolation { reason }) if reason == expected)
        );
        assert!(
            matches!(serde_json::from_slice::<AggregateBudgetRootBindingBody>(&serde_json::to_vec(&malformed.body)?), Err(error) if error.is_data())
        );
        assert!(
            matches!(serde_json::from_value::<AggregateBudgetRootBindingBody>(serde_json::to_value(&malformed.body)?), Err(error) if error.is_data())
        );
        assert!(
            matches!(serde_json::from_slice::<AggregateBudgetRootBinding>(&serde_json::to_vec(&malformed)?), Err(error) if error.is_data())
        );
        assert!(
            matches!(serde_json::from_value::<AggregateBudgetRootBinding>(serde_json::to_value(&malformed)?), Err(error) if error.is_data())
        );
        Ok(())
    };
    let mut empty = binding.body.clone();
    empty.root_capability_id.clear();
    reject(
        empty,
        "aggregate budget root_capability_id must not be empty",
    )?;
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "z".repeat(64),
    ] {
        let mut capability = binding.body.clone();
        capability.root_capability_hash = invalid.clone();
        reject(
            capability,
            "aggregate budget root_capability_hash must be lowercase SHA-256 hex",
        )?;
        let mut scope = binding.body.clone();
        scope.root_scope_hash = invalid;
        reject(
            scope,
            "aggregate budget root_scope_hash must be lowercase SHA-256 hex",
        )?;
    }
    Ok(())
}
