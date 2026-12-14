use alloc::string::ToString;
use alloc::vec;

use super::aggregate_invocation::{
    verify_aggregate_invocation_budget, AggregateInvocationBudget, AggregateInvocationScope,
};
use super::attenuation::{
    compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationLink,
    DelegationLinkBody, DelegationParent,
};
use super::cumulative_approval::{
    cumulative_approval_delegation_marker, verify_cumulative_approval_constraints,
    CumulativeApprovalDelegationMarker, CumulativeApprovalRootBinding,
    CumulativeApprovalRootBindingBody, MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER,
};
use super::scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant};
use super::tests::{capability_signer, delegator_keys, subject_signer};
use super::token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody};
use crate::canonical::canonical_json_bytes;
use crate::crypto::{Keypair, PublicKey};
use crate::delegation_receipt::ScopeAttenuation;
use crate::error::Error;
use alloc::sync::Arc;

type TestResult = core::result::Result<(), Box<dyn std::error::Error>>;

fn cumulative_constraint(threshold: u64) -> Constraint {
    cumulative_constraint_for("budget-1", 7, threshold)
}

fn cumulative_constraint_for(
    approval_budget_id: &str,
    approval_budget_epoch: u64,
    threshold: u64,
) -> Constraint {
    Constraint::RequireCumulativeApprovalAbove {
        threshold: MonetaryAmount {
            units: threshold,
            currency: "USD".to_string(),
        },
        approval_budget_id: approval_budget_id.to_string(),
        approval_budget_epoch,
        cumulative_approval_root_binding: None,
    }
}

fn bound_tool_scope(
    root: &CapabilityToken,
    delegable: bool,
    threshold: u64,
) -> TestResultValue<ChioScope> {
    let mut scope = tool_scope(delegable, Some(threshold));
    let constraint = scope
        .grants
        .first_mut()
        .and_then(|grant| grant.constraints.first_mut())
        .ok_or_else(|| std::io::Error::other("child constraint missing"))?;
    constraint.set_cumulative_approval_root_binding(Some(binding(root)?.clone()))?;
    Ok(scope)
}

fn tool_scope(delegable: bool, threshold: Option<u64>) -> ChioScope {
    let mut operations = vec![Operation::Invoke];
    if delegable {
        operations.push(Operation::Delegate);
    }
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "server".to_string(),
            tool_name: "tool".to_string(),
            operations,
            constraints: threshold.into_iter().map(cumulative_constraint).collect(),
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

fn family_root(
    issuer: &Arc<Keypair>,
    subject: &Arc<Keypair>,
) -> crate::error::Result<CapabilityToken> {
    CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-root",
            &issuer.public_key(),
            &subject.public_key(),
            tool_scope(true, Some(100)),
        ),
        &capability_signer(issuer),
    )
}

fn binding(
    root: &CapabilityToken,
) -> TestResultValue<&super::cumulative_approval::CumulativeApprovalRootBinding> {
    binding_for_grant(root, 0)
}

fn binding_for_grant(
    root: &CapabilityToken,
    grant_index: usize,
) -> TestResultValue<&super::cumulative_approval::CumulativeApprovalRootBinding> {
    root.scope
        .grants
        .get(grant_index)
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .ok_or_else(|| std::io::Error::other("root binding missing").into())
}

type TestResultValue<T> = core::result::Result<T, Box<dyn std::error::Error>>;

const ROOT_MISMATCH: &str = "cumulative approval root binding does not match the direct root token";
const FIXED_FIELDS: &str =
    "cumulative approval constraint changed fields fixed by its root binding";

fn refusal<T>(result: crate::error::Result<T>) -> TestResultValue<Error> {
    match result {
        Err(error) => Ok(error),
        Ok(_) => Err(std::io::Error::other("operation was accepted").into()),
    }
}

#[track_caller]
fn assert_violation(error: &Error, expected: &str) {
    match error {
        Error::AttenuationViolation { reason } => assert_eq!(reason, expected),
        other => panic!("expected AttenuationViolation({expected:?}), got {other:?}"),
    }
}

#[track_caller]
fn refused_with<T>(result: crate::error::Result<T>, expected: &str) -> TestResult {
    assert_violation(&refusal(result)?, expected);
    Ok(())
}

fn child_token(
    root: &CapabilityToken,
    root_subject: &Arc<Keypair>,
    delegatee: &Arc<Keypair>,
    threshold: Option<u64>,
    issuer: &Arc<Keypair>,
) -> TestResultValue<CapabilityToken> {
    let mut child_scope = tool_scope(false, threshold);
    if let Some(constraint) = child_scope
        .grants
        .first_mut()
        .and_then(|grant| grant.constraints.first_mut())
    {
        constraint.set_cumulative_approval_root_binding(Some(binding(root)?.clone()))?;
    }
    let body = delegated_body(root, root_subject, delegatee, child_scope, issuer)?;
    let child = CapabilityToken::sign_attenuated_with_keys(
        narrowed_body(root, body)?,
        delegator_keys(&[root_subject.public_key()]),
        &capability_signer(issuer),
    )?;
    assert!(child.requires_chain_binding());
    child.validate_chain_binding(&scope_hash(&root.scope)?)?;
    assert!(child.verify_signature(&issuer.public_key())?);
    Ok(child)
}

// Callers supply the locally minted fixture root as authority, never a child or its links.
fn delegated_body(
    root: &CapabilityToken,
    root_subject: &Arc<Keypair>,
    delegatee: &Arc<Keypair>,
    child_scope: ChioScope,
    issuer: &Arc<Keypair>,
) -> TestResultValue<CapabilityTokenBody> {
    let receipt = delegate(
        DelegationParent {
            token: root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &child_scope,
        &subject_signer(root_subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        200,
        [9_u8; 16],
    )?;
    let mut body = token_body(
        "cap-child",
        &issuer.public_key(),
        &delegatee.public_key(),
        child_scope,
    );
    body.issued_at = receipt.link.timestamp;
    body.delegation_chain = receipt.complete_chain();
    Ok(body)
}

fn narrowed_body(
    root: &CapabilityToken,
    body: CapabilityTokenBody,
) -> crate::error::Result<CapabilityTokenAttenuationBody> {
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&root.scope)?,
        child_scope_hash: scope_hash(&body.scope)?,
        normalized_subset_proof: compute_attenuation_witness(&root.scope, &body.scope)?,
    };
    Ok(CapabilityTokenAttenuationBody {
        body,
        caveats: vec![],
        scope_attenuations: vec![],
        attenuation_proof: proof,
        budget_share_bps: None,
    })
}

// Deliberately invalid lineage must still reach the verifier without local issuance.
fn sign_verifier_fixture(
    body: CapabilityTokenBody,
    keys: crate::crypto::KeySet,
    issuer: &Arc<Keypair>,
) -> crate::error::Result<CapabilityToken> {
    use super::token::{CapabilityTokenSigningBody, CHIO_CAPABILITY_SCHEMA};
    use crate::crypto::{sign_wrapped_for_identity, verify_wrapped};
    let pin = issuer.public_key();
    let input = CapabilityTokenSigningBody {
        schema: CHIO_CAPABILITY_SCHEMA.to_string(),
        body,
        caveats: vec![],
        scope_attenuations: None,
        attenuation_proof: None,
        budget_share_bps: None,
    };
    let signature = sign_wrapped_for_identity(
        &capability_signer(issuer),
        &pin,
        CHIO_CAPABILITY_SCHEMA,
        &input,
    )?
    .0
    .signature;
    let body = input.body;
    let token = CapabilityToken {
        schema: input.schema,
        id: body.id,
        issuer: body.issuer,
        subject: body.subject,
        scope: body.scope,
        issued_at: body.issued_at,
        expires_at: body.expires_at,
        delegation_chain: body.delegation_chain,
        aggregate_invocation_budget: body.aggregate_invocation_budget,
        caveats: input.caveats,
        scope_attenuations: input.scope_attenuations,
        attenuation_proof: input.attenuation_proof,
        budget_share_bps: input.budget_share_bps,
        signature,
        keys: Some(keys),
    };
    verify_wrapped(
        &pin,
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
        &token.signature,
    )?;
    Ok(token)
}

fn two_grant_scope() -> ChioScope {
    let mut first = tool_scope(true, Some(100)).grants.remove(0);
    first.server_id = "server-a".to_string();
    let mut second = first.clone();
    second.server_id = "server-b".to_string();
    ChioScope {
        grants: vec![first, second],
        ..ChioScope::default()
    }
}

fn mutation_rejected(
    root: &CapabilityToken,
    token_signer: &Arc<Keypair>,
    binding_signer: &Arc<Keypair>,
    mutate: impl FnOnce(&mut CumulativeApprovalRootBindingBody),
) -> TestResultValue<Error> {
    let mut body = root.body();
    let constraint = body
        .scope
        .grants
        .first_mut()
        .and_then(|grant| grant.constraints.first_mut())
        .ok_or_else(|| std::io::Error::other("root constraint missing"))?;
    let mut binding_body = constraint
        .cumulative_approval_root_binding()
        .ok_or_else(|| std::io::Error::other("root binding missing"))?
        .body
        .clone();
    mutate(&mut binding_body);
    // Sign the mutated body independently so issuance still sees malformed
    // schemas that the typed binding constructor would reject beforehand.
    let signature = crate::crypto::sign_wrapped_bytes(
        &capability_signer(binding_signer),
        super::cumulative_approval::CUMULATIVE_APPROVAL_ROOT_SCHEMA,
        &crate::canonical::CanonicalBytes::from_serializable(&binding_body)?,
    )?
    .signature;
    constraint.set_cumulative_approval_root_binding(Some(CumulativeApprovalRootBinding {
        body: binding_body,
        signature,
    }))?;
    refusal(CapabilityToken::sign(
        body,
        &capability_signer(token_signer),
    ))
}

#[test]
fn cumulative_approval_wire_is_distinct_from_legacy_per_request_threshold() -> TestResult {
    let legacy = Constraint::RequireApprovalAbove {
        threshold_units: 100,
    };
    let cumulative = cumulative_constraint(100);
    let legacy_value = serde_json::to_value(&legacy)?;
    let cumulative_value = serde_json::to_value(&cumulative)?;

    assert_eq!(legacy_value["type"], "require_approval_above");
    assert_eq!(
        cumulative_value["type"],
        "require_cumulative_approval_above"
    );
    assert!(legacy_value["value"].get("approval_budget_id").is_none());
    assert!(cumulative_value["value"].get("threshold_units").is_none());
    assert!(!legacy.is_cumulative_approval());
    assert!(cumulative.is_cumulative_approval());
    Ok(())
}

#[test]
fn cumulative_approval_delegable_direct_signing_requires_family_helper() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let body = token_body(
        "cap-unbound-root",
        &issuer.public_key(),
        &subject.public_key(),
        tool_scope(true, Some(100)),
    );

    refused_with(
        CapabilityToken::sign(body, &capability_signer(&issuer)),
        "delegable or delegated cumulative approval constraint requires a root binding",
    )?;
    Ok(())
}

#[test]
fn aggregate_and_cumulative_roots_require_a_joint_binding() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &subject)?;

    let composition =
        CapabilityToken::sign_aggregate_family_root(root.body(), 3, &capability_signer(&issuer));
    assert!(matches!(
        composition,
        Err(error) if error.to_string().contains("cannot be combined")
    ));

    let mut combined = CapabilityToken::sign(
        token_body(
            "cap-combined-wire",
            &issuer.public_key(),
            &subject.public_key(),
            tool_scope(false, Some(100)),
        ),
        &capability_signer(&issuer),
    )?;
    combined.aggregate_invocation_budget = Some(AggregateInvocationBudget {
        scope: AggregateInvocationScope::Capability,
        max_invocations: 3,
        root_binding: None,
    });
    let validation = combined.validate_schema();
    assert!(matches!(
        validation,
        Err(error) if error.to_string().contains("cannot be combined")
    ));
    Ok(())
}

#[test]
fn cumulative_approval_wire_rejects_unknown_fields() -> TestResult {
    let mut value = serde_json::to_value(cumulative_constraint(100))?;
    value["value"]["rogue"] = serde_json::Value::Bool(true);
    let error = serde_json::from_value::<Constraint>(value)
        .err()
        .ok_or_else(|| std::io::Error::other("unknown field was accepted"))?;
    assert!(
        error.to_string().starts_with("unknown field `rogue`"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cumulative_approval_direct_nondelegable_constraint_has_no_family_binding() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let token = CapabilityToken::sign(
        token_body(
            "cap-direct",
            &issuer.public_key(),
            &subject.public_key(),
            tool_scope(false, Some(100)),
        ),
        &capability_signer(&issuer),
    )?;
    let verified = verify_cumulative_approval_constraints(&token, &[issuer.public_key()], None)?;

    assert_eq!(verified.len(), 1);
    assert!(!verified[0].owner_id.is_empty());
    assert_eq!(verified[0].authority_id, issuer.public_key().id());
    assert!(verified[0].delegation_root_id.is_none());
    assert!(verified[0].root_binding_digest.is_none());
    assert_eq!(verified[0].authority_threshold, verified[0].threshold);
    Ok(())
}

#[test]
fn cumulative_approval_family_root_and_sibling_share_owner() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let first_delegatee = Arc::new(Keypair::generate());
    let second_delegatee = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let first = child_token(&root, &root_subject, &first_delegatee, Some(100), &issuer)?;
    let second = child_token(&root, &root_subject, &second_delegatee, Some(80), &issuer)?;

    let root_verified =
        verify_cumulative_approval_constraints(&root, &[issuer.public_key()], None)?;
    let first_verified =
        verify_cumulative_approval_constraints(&first, &[issuer.public_key()], Some(&root))?;
    let second_verified =
        verify_cumulative_approval_constraints(&second, &[issuer.public_key()], Some(&root))?;

    assert_eq!(root_verified[0].owner_id, first_verified[0].owner_id);
    assert_eq!(first_verified[0].owner_id, second_verified[0].owner_id);
    assert_eq!(second_verified[0].authority_id, issuer.public_key().id());
    assert_eq!(
        second_verified[0].delegation_root_id.as_deref(),
        Some(root.id.as_str())
    );
    assert_eq!(
        root_verified[0].root_grant_hash,
        first_verified[0].root_grant_hash
    );
    assert_eq!(second_verified[0].threshold.units, 80);
    assert_eq!(second_verified[0].authority_threshold.units, 100);
    assert_eq!(
        first_verified[0].authority_threshold,
        second_verified[0].authority_threshold
    );
    assert_eq!(
        canonical_json_bytes(binding(&first)?)?,
        canonical_json_bytes(binding(&second)?)?
    );
    Ok(())
}

#[test]
fn cumulative_approval_delegation_rejects_omission() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;

    refused_with(
        delegate(
            DelegationParent {
                token: &root,
                trusted_scope_hash: &scope_hash(&root.scope)?,
                issuer_key: &issuer.public_key(),
            },
            &tool_scope(false, None),
            &subject_signer(&root_subject),
            &Keypair::generate().public_key(),
            ScopeAttenuation::empty(),
            200,
            [1_u8; 16],
        ),
        "child scope is not a subset of parent scope",
    )?;
    Ok(())
}

#[test]
fn cumulative_approval_delegation_rejects_binding_mutation() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let mut child_scope = tool_scope(false, Some(100));
    let mut changed = binding(&root)?.clone();
    changed.body.approval_budget_epoch += 1;
    child_scope.grants[0].constraints[0].set_cumulative_approval_root_binding(Some(changed))?;

    assert!(matches!(
        delegate(
            DelegationParent {
                token: &root,
                trusted_scope_hash: &scope_hash(&root.scope)?,
                issuer_key: &issuer.public_key(),
            },
            &child_scope,
            &subject_signer(&root_subject),
            &Keypair::generate().public_key(),
            ScopeAttenuation::empty(),
            200,
            [2_u8; 16],
        ),
        Err(Error::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn cumulative_approval_delegation_rejects_fresh_constraint() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign(
        token_body(
            "cap-unbound",
            &issuer.public_key(),
            &root_subject.public_key(),
            tool_scope(true, None),
        ),
        &capability_signer(&issuer),
    )?;
    let child_scope = tool_scope(false, Some(100));

    refused_with(
        delegate(
            DelegationParent {
                token: &root,
                trusted_scope_hash: &scope_hash(&root.scope)?,
                issuer_key: &issuer.public_key(),
            },
            &child_scope,
            &subject_signer(&root_subject),
            &Keypair::generate().public_key(),
            ScopeAttenuation::empty(),
            200,
            [3_u8; 16],
        ),
        "child scope is not a subset of parent scope",
    )?;
    Ok(())
}

#[test]
fn cumulative_approval_verifier_rejects_unrelated_root_evidence() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let child = child_token(&root, &root_subject, &delegatee, Some(100), &issuer)?;
    let unrelated = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-other",
            &issuer.public_key(),
            &Keypair::generate().public_key(),
            tool_scope(true, Some(100)),
        ),
        &capability_signer(&issuer),
    )?;

    refused_with(
        verify_cumulative_approval_constraints(&child, &[issuer.public_key()], Some(&unrelated)),
        "delegation chain does not originate from the authenticated root token",
    )?;
    Ok(())
}

#[test]
fn cumulative_approval_link_scope_hash_authenticates_bound_root_scope() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: root.id.clone(),
            delegator: root.subject,
            delegatee: delegatee.public_key().id(),
            attenuations: vec![],
            timestamp: 200,
            scope_hash: scope_hash(&root.scope)?,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&root_subject),
    )?;

    assert_eq!(link.scope_hash, scope_hash(&root.scope)?);
    Ok(())
}

#[test]
fn cumulative_approval_identical_budget_fields_on_distinct_grants_have_distinct_owners(
) -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-two-grants",
            &issuer.public_key(),
            &subject.public_key(),
            two_grant_scope(),
        ),
        &capability_signer(&issuer),
    )?;
    let verified = verify_cumulative_approval_constraints(&root, &[issuer.public_key()], None)?;

    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].grant_index, 0);
    assert_eq!(verified[1].grant_index, 1);
    assert_ne!(verified[0].root_grant_hash, verified[1].root_grant_hash);
    assert_ne!(verified[0].owner_id, verified[1].owner_id);
    Ok(())
}

#[test]
fn cumulative_approval_projection_preserves_sparse_grant_indices() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let mut grants = two_grant_scope().grants;
    grants[1].constraints = vec![cumulative_constraint_for("budget-2", 8, 80)];
    let mut gap = grants[0].clone();
    gap.server_id = "gap-a".to_string();
    gap.constraints.clear();
    grants.insert(0, gap.clone());
    gap.server_id = "gap-b".to_string();
    grants.insert(2, gap);
    let token = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-sparse-grants",
            &issuer.public_key(),
            &subject.public_key(),
            ChioScope {
                grants,
                ..ChioScope::default()
            },
        ),
        &capability_signer(&issuer),
    )?;

    let verified = verify_cumulative_approval_constraints(&token, &[issuer.public_key()], None)?;
    let projected = verified
        .iter()
        .map(|constraint| {
            (
                constraint.approval_budget_id.as_str(),
                constraint.grant_index,
            )
        })
        .collect::<Vec<_>>();

    assert_eq!(projected, vec![("budget-1", 1), ("budget-2", 3)]);
    Ok(())
}

#[test]
fn cumulative_approval_grafted_grant_binding_rejects() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-graft",
            &issuer.public_key(),
            &subject.public_key(),
            two_grant_scope(),
        ),
        &capability_signer(&issuer),
    )?;
    let mut body = root.body();
    let first_binding = binding_for_grant(&root, 0)?.clone();
    body.scope.grants[1].constraints[0]
        .set_cumulative_approval_root_binding(Some(first_binding))?;

    refused_with(
        CapabilityToken::sign(body, &capability_signer(&issuer)),
        ROOT_MISMATCH,
    )?;
    Ok(())
}

#[test]
fn cumulative_approval_signer_root_round_trip() -> TestResult {
    let signer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-signer-root",
            &signer.public_key(),
            &subject.public_key(),
            tool_scope(true, Some(100)),
        ),
        &capability_signer(&signer),
    )?;
    let wire = serde_json::to_vec(&root)?;
    let decoded: CapabilityToken = serde_json::from_slice(&wire)?;

    assert!(decoded.verify_signature(&signer.public_key())?);
    assert_eq!(
        canonical_json_bytes(binding(&root)?)?,
        canonical_json_bytes(binding(&decoded)?)?
    );
    assert_eq!(
        verify_cumulative_approval_constraints(&decoded, &[signer.public_key()], None)?.len(),
        1
    );
    Ok(())
}

#[test]
fn cumulative_approval_root_binds_signer_key_epoch() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = CapabilityToken::sign_cumulative_approval_family_root_at_epoch(
        token_body(
            "cap-key-epoch",
            &issuer.public_key(),
            &subject.public_key(),
            tool_scope(true, Some(100)),
        ),
        7,
        &capability_signer(&issuer),
    )?;

    assert_eq!(binding(&root)?.body.signer_key_epoch, 7);
    assert!(root.verify_signature(&issuer.public_key())?);
    Ok(())
}

#[test]
fn cumulative_approval_rejects_every_root_binding_field_mutation() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &subject)?;
    let other = Arc::new(Keypair::generate());

    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.schema = "chio.cumulative-approval-root.invalid".to_string();
        })?,
        "unsupported cumulative approval root schema chio.cumulative-approval-root.invalid",
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.signer_key_epoch += 1;
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_capability_id.push_str("-changed");
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_capability_hash = "00".repeat(32);
        })?,
        ROOT_MISMATCH,
    );
    assert!(matches!(
        mutation_rejected(&root, &issuer, &other, |body| {
            body.root_issuer = other.public_key().id();
        })?,
        Error::SignerKeyMismatch
    ));
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_subject = Keypair::generate().public_key().id();
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_scope_hash = "11".repeat(32);
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_grant_hash = "22".repeat(32);
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.approval_budget_id.push_str("-changed");
        })?,
        FIXED_FIELDS,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.approval_budget_epoch += 1;
        })?,
        FIXED_FIELDS,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.threshold.units += 1;
        })?,
        ROOT_MISMATCH,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.threshold.currency = "EUR".to_string();
        })?,
        FIXED_FIELDS,
    );
    assert_violation(
        &mutation_rejected(&root, &issuer, &issuer, |body| {
            body.root_expires_at += 1;
        })?,
        ROOT_MISMATCH,
    );
    Ok(())
}

#[test]
fn cumulative_approval_rejects_multi_hop_scope_pivot_and_intermediate_predating() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let intermediate = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let mut root_scope = tool_scope(true, Some(100));
    root_scope.grants[0].server_id = "*".to_string();
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-multi-root",
            &issuer.public_key(),
            &root_subject.public_key(),
            root_scope,
        ),
        &capability_signer(&issuer),
    )?;
    let mut intermediate_scope = bound_tool_scope(&root, true, 90)?;
    intermediate_scope.grants[0].server_id = "server-a".to_string();
    let first = delegate(
        DelegationParent {
            token: &root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &intermediate_scope,
        &subject_signer(&root_subject),
        &intermediate.public_key(),
        ScopeAttenuation::empty(),
        200,
        [10_u8; 16],
    )?;
    assert!(first.cumulative_approval.is_some());
    assert_eq!(first.cumulative_approval, first.link.cumulative_approval);
    first.canonical_bytes()?;

    let mut intermediate_body = token_body(
        "cap-intermediate",
        &issuer.public_key(),
        &intermediate.public_key(),
        intermediate_scope,
    );
    intermediate_body.issued_at = 250;
    intermediate_body.delegation_chain = first.complete_chain();
    let intermediate_token = sign_verifier_fixture(
        intermediate_body,
        delegator_keys(&[root_subject.public_key()]),
        &issuer,
    )?;
    let mut chronology_scope = bound_tool_scope(&root, false, 80)?;
    chronology_scope.grants[0].server_id = "server-a".to_string();
    refused_with(
        delegate(
            DelegationParent {
                token: &intermediate_token,
                trusted_scope_hash: &scope_hash(&root.scope)?,
                issuer_key: &issuer.public_key(),
            },
            &chronology_scope,
            &subject_signer(&intermediate),
            &delegatee.public_key(),
            ScopeAttenuation::empty(),
            300,
            [11_u8; 16],
        ),
        "plain parent scope does not match trusted scope hash",
    )?;

    // Project a second marker only from an unchanged, trusted pass-through.
    let pass = delegate(
        DelegationParent {
            token: &root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &root.scope,
        &subject_signer(&root_subject),
        &intermediate.public_key(),
        ScopeAttenuation::empty(),
        200,
        [16_u8; 16],
    )?;
    assert_eq!(pass.cumulative_approval, first.cumulative_approval);
    let mut pass_body = token_body(
        "cap-pass-through",
        &issuer.public_key(),
        &intermediate.public_key(),
        root.scope.clone(),
    );
    pass_body.issued_at = 250;
    pass_body.delegation_chain = pass.complete_chain();
    let pass_token = CapabilityToken::sign_with_keys(
        pass_body,
        delegator_keys(&[root_subject.public_key()]),
        &capability_signer(&issuer),
    )?;
    let projected = delegate(
        DelegationParent {
            token: &pass_token,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &root.scope,
        &subject_signer(&intermediate),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        300,
        [11_u8; 16],
    )?;
    assert_eq!(projected.cumulative_approval, first.cumulative_approval);
    assert_eq!(
        projected.cumulative_approval,
        projected.link.cumulative_approval
    );
    projected.canonical_bytes()?;

    let marker = first
        .cumulative_approval
        .clone()
        .ok_or_else(|| std::io::Error::other("cumulative marker missing"))?;
    let make_leaf =
        |id: &str, scope: ChioScope, timestamp: u64| -> crate::error::Result<CapabilityToken> {
            let second = DelegationLink::sign(
                DelegationLinkBody {
                    capability_id: intermediate_token.id.clone(),
                    delegator: intermediate.public_key().id(),
                    delegatee: delegatee.public_key().id(),
                    attenuations: vec![],
                    timestamp,
                    scope_hash: scope_hash(&intermediate_token.scope)?,
                    aggregate_budget: None,
                    cumulative_approval: Some(marker.clone()),
                },
                &subject_signer(&intermediate),
            )?;
            let mut body = token_body(id, &issuer.public_key(), &delegatee.public_key(), scope);
            body.issued_at = 300;
            body.delegation_chain = intermediate_token
                .delegation_chain
                .iter()
                .cloned()
                .chain(core::iter::once(second))
                .collect();
            sign_verifier_fixture(
                body,
                delegator_keys(&[root_subject.public_key(), intermediate.public_key()]),
                &issuer,
            )
        };

    let mut pivot_scope = bound_tool_scope(&root, false, 80)?;
    pivot_scope.grants[0].server_id = "server-b".to_string();
    let pivot = make_leaf("cap-multi-pivot", pivot_scope, 275)?;
    let chronology = make_leaf(
        "cap-multi-chronology",
        chronology_scope,
        intermediate_token.issued_at.saturating_sub(1),
    )?;

    for leaf in [&pivot, &chronology] {
        let error =
            match verify_cumulative_approval_constraints(leaf, &[issuer.public_key()], Some(&root))
            {
                Err(error) => error,
                Ok(_) => {
                    return Err(std::io::Error::other(
                        "multi-hop cumulative family did not fail closed",
                    )
                    .into());
                }
            };
        assert!(error.to_string().contains("per-hop signed child-scope"));
    }
    Ok(())
}

#[test]
fn cumulative_approval_marker_is_bounded_sorted_and_deduplicated() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root_scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "server".to_string(),
            tool_name: "tool".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![
                cumulative_constraint_for("budget-z", 9, 100),
                cumulative_constraint_for("budget-z", 9, 100),
                cumulative_constraint_for("budget-a", 3, 50),
            ],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-marker-root",
            &issuer.public_key(),
            &subject.public_key(),
            root_scope,
        ),
        &capability_signer(&issuer),
    )?;
    let receipt = delegate(
        DelegationParent {
            token: &root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &root.scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        200,
        [12_u8; 16],
    )?;
    let marker = receipt
        .cumulative_approval
        .as_ref()
        .ok_or_else(|| std::io::Error::other("cumulative marker missing"))?;
    assert_eq!(marker.bindings().len(), 2);
    let value = serde_json::to_value(marker)?;
    assert_eq!(
        value["bindings"][0]["approval_budget_id"],
        serde_json::json!("budget-a")
    );
    assert_eq!(
        value["bindings"][1]["approval_budget_id"],
        serde_json::json!("budget-z")
    );

    let mut reversed_value = value.clone();
    reversed_value["bindings"]
        .as_array_mut()
        .ok_or_else(|| std::io::Error::other("marker bindings missing"))?
        .reverse();
    let reversed: CumulativeApprovalDelegationMarker = serde_json::from_value(reversed_value)?;
    let mut reversed_body = receipt.link.body();
    reversed_body.cumulative_approval = Some(reversed);
    refused_with(
        DelegationLink::sign(reversed_body, &subject_signer(&subject)),
        "cumulative approval delegation bindings must be sorted and unique",
    )?;

    let entry = value["bindings"][0].clone();
    let oversized_value = serde_json::json!({
        "bindings": vec![entry; MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER + 1]
    });
    let oversized: CumulativeApprovalDelegationMarker = serde_json::from_value(oversized_value)?;
    let mut oversized_body = receipt.link.body();
    oversized_body.cumulative_approval = Some(oversized);
    refused_with(
        DelegationLink::sign(oversized_body, &subject_signer(&subject)),
        &format!("cumulative approval delegation marker must contain 1 to {MAX_CUMULATIVE_APPROVAL_BINDINGS_PER_MARKER} bindings"),
    )?;

    let mut unknown_value = value;
    unknown_value["bindings"][0]["rogue"] = serde_json::Value::Bool(true);
    let error = serde_json::from_value::<CumulativeApprovalDelegationMarker>(unknown_value)
        .err()
        .ok_or_else(|| std::io::Error::other("unknown field was accepted"))?;
    assert!(
        error.to_string().starts_with("unknown field `rogue`"),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn cumulative_approval_rejects_link_witness_and_receipt_projection_changes() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let child_scope = bound_tool_scope(&root, false, 80)?;
    let receipt = delegate(
        DelegationParent {
            token: &root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &child_scope,
        &subject_signer(&root_subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        200,
        [13_u8; 16],
    )?;
    let marker = receipt
        .cumulative_approval
        .clone()
        .ok_or_else(|| std::io::Error::other("cumulative marker missing"))?;
    let mut marker_value = serde_json::to_value(&marker)?;
    marker_value["bindings"][0]["root_binding_digest"] = serde_json::Value::String("00".repeat(32));
    let changed_marker: CumulativeApprovalDelegationMarker = serde_json::from_value(marker_value)?;

    let mut omitted_link_body = receipt.link.body();
    omitted_link_body.cumulative_approval = None;
    let omitted_link = DelegationLink::sign(omitted_link_body, &subject_signer(&root_subject))?;
    let mut omitted_token_body = token_body(
        "cap-omitted-marker",
        &issuer.public_key(),
        &delegatee.public_key(),
        child_scope.clone(),
    );
    omitted_token_body.issued_at = receipt.link.timestamp;
    omitted_token_body.delegation_chain = vec![omitted_link];
    refused_with(
        CapabilityToken::sign_attenuated_with_keys(
            narrowed_body(&root, omitted_token_body)?,
            delegator_keys(&[root_subject.public_key()]),
            &capability_signer(&issuer),
        ),
        "final delegation link changed or omitted cumulative approval markers",
    )?;

    let mut changed_link_body = receipt.link.body();
    changed_link_body.cumulative_approval = Some(changed_marker.clone());
    let changed_link = DelegationLink::sign(changed_link_body, &subject_signer(&root_subject))?;
    let mut changed_token_body = token_body(
        "cap-changed-marker",
        &issuer.public_key(),
        &delegatee.public_key(),
        child_scope.clone(),
    );
    changed_token_body.issued_at = receipt.link.timestamp;
    changed_token_body.delegation_chain = vec![changed_link];
    refused_with(
        CapabilityToken::sign_attenuated_with_keys(
            narrowed_body(&root, changed_token_body)?,
            delegator_keys(&[root_subject.public_key()]),
            &capability_signer(&issuer),
        ),
        "final delegation link changed or omitted cumulative approval markers",
    )?;

    let mut attenuated_body = narrowed_body(
        &root,
        token_body(
            "cap-witness",
            &issuer.public_key(),
            &delegatee.public_key(),
            child_scope,
        ),
    )?;
    attenuated_body.body.issued_at = receipt.link.timestamp;
    attenuated_body.body.delegation_chain = receipt.complete_chain();
    CapabilityToken::sign_attenuated_with_keys(
        attenuated_body.clone(),
        delegator_keys(&[root_subject.public_key()]),
        &capability_signer(&issuer),
    )?;

    let mut omitted_witness = attenuated_body.clone();
    omitted_witness
        .attenuation_proof
        .normalized_subset_proof
        .cumulative_approval = None;
    refused_with(
        CapabilityToken::sign_attenuated_with_keys(
            omitted_witness,
            delegator_keys(&[root_subject.public_key()]),
            &capability_signer(&issuer),
        ),
        "attenuation witness changed or omitted cumulative approval markers",
    )?;

    let mut changed_witness = attenuated_body;
    changed_witness
        .attenuation_proof
        .normalized_subset_proof
        .cumulative_approval = Some(changed_marker);
    refused_with(
        CapabilityToken::sign_attenuated_with_keys(
            changed_witness,
            delegator_keys(&[root_subject.public_key()]),
            &capability_signer(&issuer),
        ),
        "attenuation witness changed or omitted cumulative approval markers",
    )?;

    let mut changed_receipt = receipt;
    changed_receipt.cumulative_approval = None;
    refused_with(
        changed_receipt.canonical_bytes(),
        "delegation receipt cumulative approval marker does not match its signed link",
    )?;
    Ok(())
}

#[test]
fn cumulative_approval_rejects_root_binding_and_first_marker_grafts() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let root_subject = Arc::new(Keypair::generate());
    let other_subject = Arc::new(Keypair::generate());
    let intermediate = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &root_subject)?;
    let mut other_scope = tool_scope(true, Some(100));
    other_scope.grants[0].constraints = vec![cumulative_constraint_for("budget-z", 9, 100)];
    let other_root = CapabilityToken::sign_cumulative_approval_family_root(
        token_body(
            "cap-other-marker-root",
            &issuer.public_key(),
            &other_subject.public_key(),
            other_scope,
        ),
        &capability_signer(&issuer),
    )?;
    let child_scope = bound_tool_scope(&root, false, 80)?;
    let other_child_scope = {
        let mut scope = tool_scope(false, None);
        scope.grants[0].constraints = vec![Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 80,
                currency: "USD".to_string(),
            },
            approval_budget_id: "budget-z".to_string(),
            approval_budget_epoch: 9,
            cumulative_approval_root_binding: Some(Box::new(binding(&other_root)?.clone())),
        }];
        scope
    };
    let first = delegate(
        DelegationParent {
            token: &root,
            trusted_scope_hash: &scope_hash(&root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &child_scope,
        &subject_signer(&root_subject),
        &intermediate.public_key(),
        ScopeAttenuation::empty(),
        200,
        [14_u8; 16],
    )?;
    let other = delegate(
        DelegationParent {
            token: &other_root,
            trusted_scope_hash: &scope_hash(&other_root.scope)?,
            issuer_key: &issuer.public_key(),
        },
        &other_child_scope,
        &subject_signer(&other_subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        200,
        [15_u8; 16],
    )?;
    let root_marker = first
        .cumulative_approval
        .clone()
        .ok_or_else(|| std::io::Error::other("root marker missing"))?;
    let other_marker = other
        .cumulative_approval
        .clone()
        .ok_or_else(|| std::io::Error::other("other marker missing"))?;

    let mut combined_value = serde_json::to_value(&root_marker)?;
    let other_value = serde_json::to_value(&other_marker)?;
    let other_entry = other_value["bindings"]
        .as_array()
        .and_then(|bindings| bindings.first())
        .cloned()
        .ok_or_else(|| std::io::Error::other("other binding marker missing"))?;
    combined_value["bindings"]
        .as_array_mut()
        .ok_or_else(|| std::io::Error::other("root binding markers missing"))?
        .push(other_entry);
    let combined_marker: CumulativeApprovalDelegationMarker =
        serde_json::from_value(combined_value)?;
    let mut grafted_first_body = first.link.body();
    grafted_first_body.cumulative_approval = Some(combined_marker);
    let grafted_first = DelegationLink::sign(grafted_first_body, &subject_signer(&root_subject))?;
    let second = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "cap-intermediate".to_string(),
            delegator: intermediate.public_key().id(),
            delegatee: delegatee.public_key().id(),
            attenuations: vec![],
            timestamp: 300,
            scope_hash: scope_hash(&child_scope)?,
            aggregate_budget: None,
            cumulative_approval: Some(root_marker),
        },
        &subject_signer(&intermediate),
    )?;
    let mut leaf_body = token_body(
        "cap-extra-first-marker",
        &issuer.public_key(),
        &delegatee.public_key(),
        child_scope,
    );
    leaf_body.delegation_chain = vec![grafted_first, second];
    leaf_body.issued_at = 300;
    let leaf = sign_verifier_fixture(
        leaf_body,
        delegator_keys(&[root_subject.public_key(), intermediate.public_key()]),
        &issuer,
    )?;
    refused_with(verify_cumulative_approval_constraints(&leaf, &[issuer.public_key()], Some(&root)), "multi-hop cumulative approval family delegation requires per-hop signed child-scope witnesses")?;

    let grafted_binding_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: root.id.clone(),
            delegator: root.subject,
            delegatee: delegatee.public_key().id(),
            attenuations: vec![],
            timestamp: 200,
            scope_hash: scope_hash(&root.scope)?,
            aggregate_budget: None,
            cumulative_approval: Some(other_marker),
        },
        &subject_signer(&root_subject),
    )?;
    let mut grafted_binding_body = token_body(
        "cap-grafted-binding",
        &issuer.public_key(),
        &delegatee.public_key(),
        other_child_scope,
    );
    grafted_binding_body.delegation_chain = vec![grafted_binding_link];
    grafted_binding_body.issued_at = 200;
    let grafted_binding = sign_verifier_fixture(
        grafted_binding_body,
        delegator_keys(&[root_subject.public_key()]),
        &issuer,
    )?;
    refused_with(
        verify_cumulative_approval_constraints(
            &grafted_binding,
            &[issuer.public_key()],
            Some(&root),
        ),
        "first delegation link carries cumulative approval bindings outside the authenticated root",
    )?;
    Ok(())
}

#[test]
fn identical_root_bindings_signed_twice_share_one_marker_digest() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &subject)?;
    let body = binding(&root)?.body.clone();
    let first = CumulativeApprovalRootBinding::sign(body.clone(), &capability_signer(&issuer))?;
    let second = CumulativeApprovalRootBinding::sign(body, &capability_signer(&issuer))?;
    assert_ne!(first.signature, second.signature);
    assert!(first.verify_signature(&issuer.public_key())?);
    assert!(second.verify_signature(&issuer.public_key())?);
    assert_eq!(first.digest()?, second.digest()?);

    // Two constraints carrying the two signings give one marker binding.
    let mut scope = root.scope.clone();
    let grant = scope
        .grants
        .first_mut()
        .ok_or_else(|| std::io::Error::other("root grant missing"))?;
    let mut constraint = grant
        .constraints
        .first()
        .cloned()
        .ok_or_else(|| std::io::Error::other("root constraint missing"))?;
    constraint.set_cumulative_approval_root_binding(Some(first.clone()))?;
    let mut twin = constraint.clone();
    twin.set_cumulative_approval_root_binding(Some(second))?;
    grant.constraints = vec![constraint, twin];
    let marker = cumulative_approval_delegation_marker(&scope)?
        .ok_or_else(|| std::io::Error::other("cumulative marker missing"))?;
    assert_eq!(marker.bindings().len(), 1);
    let value = serde_json::to_value(&marker)?;
    assert_eq!(
        value["bindings"][0]["root_binding_digest"],
        serde_json::json!(first.digest()?)
    );
    Ok(())
}

#[test]
fn cumulative_approval_binding_requires_capability_role_and_one_pinned_issuer() -> TestResult {
    use crate::crypto::AuthorityRole;
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &subject)?;
    let bound = binding(&root)?;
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
        CumulativeApprovalRootBinding::sign(bound.body.clone(), &subject_signer(&issuer)),
        Err(Error::RoleRefusedSchema {
            role: AuthorityRole::Subject
        })
    ));
    assert!(matches!(
        CumulativeApprovalRootBinding::sign(bound.body.clone(), &capability_signer(&subject)),
        Err(Error::SignerKeyMismatch)
    ));
    let mut edited = bound.clone();
    edited.body.root_expires_at += 1;
    assert!(!edited.verify_signature(&pin)?);
    let ambiguous = verify_cumulative_approval_constraints(&root, &[pin, wrong], None);
    assert!(matches!(
        ambiguous,
        Err(Error::AttenuationViolation { reason })
            if reason == "expected exactly one resolved capability issuer"
    ));
    Ok(())
}

#[test]
fn cumulative_approval_binding_requires_closed_object_forms() -> TestResult {
    use serde_json::{json, Value};
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let root = family_root(&issuer, &subject)?;
    let bound = binding(&root)?;
    let wire = serde_json::to_value(bound)?;
    let decoded: CumulativeApprovalRootBinding = serde_json::from_value(wire.clone())?;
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
        body["signer_key_epoch"],
        body["root_capability_id"],
        body["root_capability_hash"],
        body["root_issuer"],
        body["root_subject"],
        body["root_scope_hash"],
        body["root_grant_hash"],
        body["approval_budget_id"],
        body["approval_budget_epoch"],
        body["threshold"],
        body["root_expires_at"]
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
            matches!(serde_json::from_value::<CumulativeApprovalRootBinding>(malformed), Err(error) if error.is_data())
        );
    }
    let duplicate = format!(
        r#"{{"body":{0},"signature":{1},"body":{0}}}"#,
        body, wire["signature"]
    );
    assert!(
        matches!(serde_json::from_str::<CumulativeApprovalRootBinding>(&duplicate), Err(error) if error.is_data())
    );
    let mut threshold = wire.clone();
    threshold["body"]["threshold"] =
        json!([body["threshold"]["units"], body["threshold"]["currency"]]);
    assert!(
        matches!(serde_json::from_value::<CumulativeApprovalRootBinding>(threshold), Err(error) if error.is_data())
    );
    let marker = cumulative_approval_delegation_marker(&root.scope)?
        .ok_or_else(|| std::io::Error::other("missing cumulative marker"))?;
    let marker_wire = serde_json::to_value(&marker)?;
    let round_trip: CumulativeApprovalDelegationMarker =
        serde_json::from_value(marker_wire.clone())?;
    assert_eq!(round_trip, marker);
    let entry = &marker_wire["bindings"][0];
    let sequence = json!([
        entry["approval_budget_id"],
        entry["approval_budget_epoch"],
        entry["currency"],
        entry["root_binding_digest"]
    ]);
    let mut extra = marker_wire.clone();
    extra["bindings"][0]["extra"] = Value::Null;
    for malformed in [
        json!([marker_wire["bindings"]]),
        json!({"bindings":[sequence]}),
        extra,
    ] {
        assert!(
            matches!(serde_json::from_value::<CumulativeApprovalDelegationMarker>(malformed), Err(error) if error.is_data())
        );
    }
    Ok(())
}

#[test]
fn cumulative_approval_verifies_resigned_descendant_and_rejects_invalid_inner() -> TestResult {
    use super::token::CHIO_CAPABILITY_SCHEMA;
    use crate::crypto::{sign_wrapped_for_identity, verify_wrapped};
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let pin = issuer.public_key();
    let pins = core::slice::from_ref(&pin);
    let signer = capability_signer(&issuer);
    let root = family_root(&issuer, &subject)?;
    let original = binding(&root)?;
    let fresh = CumulativeApprovalRootBinding::sign(original.body.clone(), &signer)?;
    assert_ne!(original.signature, fresh.signature);
    assert!(original.verify_signature(&pin)?);
    assert!(fresh.verify_signature(&pin)?);

    let mut scope = bound_tool_scope(&root, false, 80)?;
    scope.grants[0].constraints[0].set_cumulative_approval_root_binding(Some(fresh.clone()))?;
    assert!(!scope.is_subset_of(&root.scope));
    refused_with(
        compute_attenuation_witness(&root.scope, &scope),
        "child scope is not a subset of parent scope",
    )?;
    assert!(root.verify_signature(&pin)?);
    let trusted_scope_hash = scope_hash(&root.scope)?;
    let parent = DelegationParent {
        token: &root,
        issuer_key: &pin,
        trusted_scope_hash: &trusted_scope_hash,
    };
    let body = delegated_body(&root, &subject, &delegatee, scope, &issuer)?;
    let keys = delegator_keys(&[subject.public_key()]);
    let child = CapabilityToken::sign_cumulative_descendant(body, keys.clone(), parent, &signer)?;
    assert!(child.verify_signature(&pin)?);
    assert_eq!(binding(&child)?, &fresh);
    assert!(verify_aggregate_invocation_budget(&child, pins, Some(&root))?.is_none());
    let owners = verify_cumulative_approval_constraints(&root, pins, None)?;
    let verified = verify_cumulative_approval_constraints(&child, pins, Some(&root))?;
    assert_eq!(verified[0].owner_id, owners[0].owner_id);
    assert_eq!(verified[0].threshold.units, 80);
    assert_eq!(verified[0].authority_threshold.units, 100);

    // Swap only the inner signature for a genuine signature over a different
    // body. Re-sign the outer token independently of issuance preflight.
    let mut other = original.body.clone();
    other.signer_key_epoch += 1;
    let mut invalid = fresh;
    invalid.signature = CumulativeApprovalRootBinding::sign(other, &signer)?.signature;
    assert!(!invalid.verify_signature(&pin)?);
    let corrupt = |mut bad: CapabilityToken| -> TestResultValue<CapabilityToken> {
        bad.scope.grants[0].constraints[0]
            .set_cumulative_approval_root_binding(Some(invalid.clone()))?;
        bad.signature =
            sign_wrapped_for_identity(&signer, &pin, CHIO_CAPABILITY_SCHEMA, &bad.signing_body())?
                .0
                .signature;
        verify_wrapped(
            &pin,
            CHIO_CAPABILITY_SCHEMA,
            &bad.signing_body(),
            &bad.signature,
        )?;
        Ok(bad)
    };
    let bad_child = corrupt(child.clone())?;
    assert!(matches!(
        CapabilityToken::sign_cumulative_descendant(
            bad_child.body(),
            keys.clone(),
            parent,
            &signer
        ),
        Err(Error::SignatureVerificationFailed)
    ));
    assert!(matches!(
        verify_cumulative_approval_constraints(&bad_child, pins, Some(&root)),
        Err(Error::SignatureVerificationFailed)
    ));
    assert!(matches!(
        verify_aggregate_invocation_budget(&bad_child, pins, Some(&root)),
        Err(Error::SignatureVerificationFailed)
    ));
    let bad_root = corrupt(root.clone())?;
    assert!(matches!(
        CapabilityToken::sign_cumulative_descendant(
            child.body(),
            keys,
            DelegationParent {
                token: &bad_root,
                ..parent
            },
            &signer
        ),
        Err(Error::SignatureVerificationFailed)
    ));
    assert!(matches!(
        verify_cumulative_approval_constraints(&child, pins, Some(&bad_root)),
        Err(Error::SignatureVerificationFailed)
    ));
    assert!(matches!(
        verify_aggregate_invocation_budget(&child, pins, Some(&bad_root)),
        Err(Error::SignatureVerificationFailed)
    ));
    Ok(())
}

#[test]
fn cumulative_approval_standalone_rejects_invalid_identity_before_sign_verify_and_decode(
) -> TestResult {
    use super::cumulative_approval::CUMULATIVE_APPROVAL_ROOT_SCHEMA;
    use crate::crypto::{sign_wrapped_for_identity, verify_wrapped};

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let signer = capability_signer(&issuer);
    let pin = issuer.public_key();
    let root = family_root(&issuer, &subject)?;
    let original = binding(&root)?;
    assert_eq!(
        serde_json::from_slice::<CumulativeApprovalRootBindingBody>(&serde_json::to_vec(
            &original.body
        )?)?,
        original.body
    );
    let reject = |body: CumulativeApprovalRootBindingBody, reason: &str| -> TestResult {
        refused_with(
            CumulativeApprovalRootBinding::sign(body.clone(), &signer),
            reason,
        )?;
        let signature =
            sign_wrapped_for_identity(&signer, &pin, CUMULATIVE_APPROVAL_ROOT_SCHEMA, &body)?
                .0
                .signature;
        verify_wrapped(&pin, CUMULATIVE_APPROVAL_ROOT_SCHEMA, &body, &signature)?;
        let signed = CumulativeApprovalRootBinding { body, signature };
        refused_with(signed.verify_signature(&pin), reason)?;
        assert!(
            matches!(serde_json::from_slice::<CumulativeApprovalRootBindingBody>(&serde_json::to_vec(&signed.body)?), Err(e) if e.is_data())
        );
        assert!(
            matches!(serde_json::from_slice::<CumulativeApprovalRootBinding>(&serde_json::to_vec(&signed)?), Err(e) if e.is_data())
        );
        Ok(())
    };

    let mut empty = original.body.clone();
    empty.root_capability_id.clear();
    reject(
        empty,
        "cumulative approval root capability id must not be empty",
    )?;
    let mut budget = original.body.clone();
    budget.approval_budget_id.clear();
    reject(
        budget,
        "cumulative approval budget id must contain 1 to 128 bytes",
    )?;
    for malformed in [
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!("{}\n", "0".repeat(64)),
    ] {
        let mut capability = original.body.clone();
        capability.root_capability_hash = malformed.clone();
        reject(
            capability,
            "cumulative approval root_capability_hash must be lowercase SHA-256 hex",
        )?;
        let mut scope = original.body.clone();
        scope.root_scope_hash = malformed.clone();
        reject(
            scope,
            "cumulative approval root_scope_hash must be lowercase SHA-256 hex",
        )?;
        let mut grant = original.body.clone();
        grant.root_grant_hash = malformed;
        reject(
            grant,
            "cumulative approval root_grant_hash must be lowercase SHA-256 hex",
        )?;
    }
    Ok(())
}

#[test]
fn cumulative_approval_invalid_second_grant_never_reaches_signer() -> TestResult {
    use crate::crypto::{AuthorityRole, RoleSigner, Signer, SigningMessage, SigningOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingIssuer(Keypair, AtomicUsize);
    impl Signer for CountingIssuer {
        fn public_key(&self) -> crate::error::Result<PublicKey> {
            Ok(self.0.public_key())
        }
        fn sign(&self, message: SigningMessage<'_>) -> crate::error::Result<SigningOutcome> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Signer::sign(&self.0, message)
        }
    }
    let issuer = Arc::new(CountingIssuer(Keypair::generate(), AtomicUsize::new(0)));
    let signer = RoleSigner::new(AuthorityRole::Capability, issuer.clone());
    let pin = issuer.0.public_key();
    let body = token_body(
        "cap-grants",
        &pin,
        &Keypair::generate().public_key(),
        two_grant_scope(),
    );
    let mut invalid = body.clone();
    invalid.scope.grants[1].constraints = vec![cumulative_constraint_for("", 7, 100)];
    refused_with(
        CapabilityToken::sign_cumulative_approval_family_root(invalid, &signer),
        "cumulative approval budget id must contain 1 to 128 bytes",
    )?;
    assert_eq!(issuer.1.load(Ordering::SeqCst), 0);
    let root = CapabilityToken::sign_cumulative_approval_family_root(body, &signer)?;
    assert!(root.verify_signature(&pin)?);
    assert_eq!(issuer.1.load(Ordering::SeqCst), 3);
    Ok(())
}

#[test]
fn cumulative_descendant_requires_independent_parent_and_signed_origin() -> TestResult {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let foreign = Arc::new(Keypair::generate());
    let pin = issuer.public_key();
    let signer = capability_signer(&issuer);
    let root = family_root(&issuer, &subject)?;
    let anchor = scope_hash(&root.scope)?;
    let parent = DelegationParent {
        token: &root,
        issuer_key: &pin,
        trusted_scope_hash: &anchor,
    };
    let body = delegated_body(
        &root,
        &subject,
        &delegatee,
        bound_tool_scope(&root, false, 80)?,
        &issuer,
    )?;
    let keys = delegator_keys(&[subject.public_key()]);
    let issue = |candidate, evidence: DelegationParent<'_>| {
        CapabilityToken::sign_cumulative_descendant(candidate, keys.clone(), evidence, &signer)
    };
    let child = issue(body.clone(), parent)?;
    assert!(child.verify_signature(&pin)?);

    let wrong_anchor = scope_hash(&body.scope)?;
    assert_ne!(wrong_anchor, anchor);
    refused_with(
        issue(
            body.clone(),
            DelegationParent {
                trusted_scope_hash: &wrong_anchor,
                ..parent
            },
        ),
        "plain parent scope does not match trusted scope hash",
    )?;
    assert!(matches!(
        issue(
            body.clone(),
            DelegationParent {
                issuer_key: &foreign.public_key(),
                ..parent
            }
        ),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        CapabilityToken::sign_cumulative_descendant(
            body.clone(),
            keys.clone(),
            parent,
            &capability_signer(&foreign)
        ),
        Err(Error::SignerKeyMismatch)
    ));

    // Re-sign each changed link and supply exactly its delegator key, so
    // neither signature failure nor missing keys can explain the refusal.
    let wrong_origin = "delegation chain does not originate from the authenticated root token";
    let mut wrong_id = body.clone();
    let mut link = wrong_id.delegation_chain[0].body();
    link.capability_id.push_str("-other");
    wrong_id.delegation_chain[0] = DelegationLink::sign(link, &subject_signer(&subject))?;
    refused_with(issue(wrong_id, parent), wrong_origin)?;

    let mut wrong_subject = body.clone();
    let mut link = wrong_subject.delegation_chain[0].body();
    link.delegator = foreign.public_key().id();
    wrong_subject.delegation_chain[0] = DelegationLink::sign(link, &subject_signer(&foreign))?;
    refused_with(
        CapabilityToken::sign_cumulative_descendant(
            wrong_subject,
            delegator_keys(&[foreign.public_key()]),
            parent,
            &signer,
        ),
        wrong_origin,
    )?;

    let mut unbound = body.clone();
    unbound.scope.grants[0].constraints[0].set_cumulative_approval_root_binding(None)?;
    refused_with(
        issue(unbound, parent),
        "delegable or delegated cumulative approval constraint requires a root binding",
    )?;

    // Remove only the parent's binding. Keep its outer issuer signature
    // valid and the original policy anchor independent of the mutation.
    let mut unbound_root = root.clone();
    unbound_root.scope.grants[0].constraints[0].set_cumulative_approval_root_binding(None)?;
    unbound_root.signature = crate::crypto::sign_wrapped_for_identity(
        &signer,
        &pin,
        super::token::CHIO_CAPABILITY_SCHEMA,
        &unbound_root.signing_body(),
    )?
    .0
    .signature;
    crate::crypto::verify_wrapped(
        &pin,
        super::token::CHIO_CAPABILITY_SCHEMA,
        &unbound_root.signing_body(),
        &unbound_root.signature,
    )?;
    refused_with(
        issue(
            body.clone(),
            DelegationParent {
                token: &unbound_root,
                ..parent
            },
        ),
        "delegable or delegated cumulative approval constraint requires a root binding",
    )?;

    let mut no_family = body.clone();
    no_family.scope.grants[0].constraints.clear();
    let mut link = no_family.delegation_chain[0].body();
    link.cumulative_approval = None;
    no_family.delegation_chain[0] = DelegationLink::sign(link, &subject_signer(&subject))?;
    refused_with(
        issue(no_family, parent),
        "cumulative descendant issuance requires bound root and child constraints",
    )?;

    let mut empty = body;
    empty.delegation_chain.clear();
    assert!(matches!(
        issue(empty, parent),
        Err(Error::InvalidKeyId(reason)) if reason == "empty delegation chain forbids keys"
    ));
    Ok(())
}

#[test]
fn cumulative_descendant_cannot_drop_parent_share_or_security_binding() -> TestResult {
    use super::caveat::{CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA};
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let signer = capability_signer(&issuer);
    let pin = issuer.public_key();
    let pins = core::slice::from_ref(&pin);
    let root = family_root(&issuer, &subject)?;
    let anchor = scope_hash(&root.scope)?;
    let keys = delegator_keys(&[subject.public_key()]);
    let body = delegated_body(
        &root,
        &subject,
        &delegatee,
        bound_tool_scope(&root, false, 80)?,
        &issuer,
    )?;
    let issue = |parent: &CapabilityToken| {
        CapabilityToken::sign_cumulative_descendant(
            body.clone(),
            keys.clone(),
            DelegationParent {
                token: parent,
                issuer_key: &pin,
                trusted_scope_hash: &anchor,
            },
            &signer,
        )
    };

    // This exact signed link and child succeed under the unrestricted root.
    let child = issue(&root)?;
    assert!(child.verify_signature(&pin)?);
    assert!(child.budget_share_bps.is_none());
    assert!(child.security_binding()?.is_none());
    let baseline = verify_cumulative_approval_constraints(&child, pins, Some(&root))?;
    assert_eq!(baseline[0].threshold.units, 80);

    // Only the authenticated parent envelope changes. Neither a bad
    // signature nor an unrelated root can account for these refusals.
    let check_loss = |parent: &CapabilityToken, reason: &str| -> TestResult {
        assert_eq!(
            canonical_json_bytes(&parent.body())?,
            canonical_json_bytes(&root.body())?
        );
        assert!(parent.verify_signature(&pin)?);
        parent.validate_chain_binding(&anchor)?;
        let direct = verify_cumulative_approval_constraints(parent, pins, None)?;
        assert_eq!(direct[0].owner_id, baseline[0].owner_id);
        refused_with(issue(parent), reason)?;
        refused_with(
            verify_cumulative_approval_constraints(&child, pins, Some(parent)),
            reason,
        )?;
        Ok(())
    };

    let mut reduced = narrowed_body(&root, root.body())?;
    reduced.budget_share_bps = Some(4_000);
    let limited = CapabilityToken::sign_attenuated(reduced, &signer)?;
    assert_eq!(limited.budget_share_bps, Some(4_000));
    check_loss(&limited, "child budget_share_bps 10000 exceeds parent budget_share_bps 4000; a delegated share cannot widen the parent's remaining budget")?;

    // A genuine proof carrying the parent's reduced share remains valid.
    let mut retained = narrowed_body(&limited, body.clone())?;
    retained.budget_share_bps = limited.budget_share_bps;
    let retained_child =
        CapabilityToken::sign_attenuated_with_keys(retained, keys.clone(), &signer)?;
    assert_eq!(retained_child.budget_share_bps, Some(4_000));
    assert!(retained_child.verify_signature(&pin)?);
    retained_child.validate_chain_binding(&anchor)?;
    let verified = verify_cumulative_approval_constraints(&retained_child, pins, Some(&limited))?;
    assert_eq!(verified[0].owner_id, baseline[0].owner_id);

    let binding = CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: "tenant".into(),
        lineage_id: "lineage".into(),
        session_id: "session".into(),
        principal_id: "principal".into(),
        isolation_epoch_id: "epoch".into(),
        context_generation: 1,
        workload_id: "workload".into(),
        server_id: "server".into(),
        workload_signer_public_key: Keypair::generate().public_key().to_text(),
    };
    let secured =
        CapabilityToken::sign_with_security_binding(root.body(), binding.clone(), &signer)?;
    assert_eq!(secured.security_binding()?, Some(binding));
    check_loss(
        &secured,
        "delegation cannot preserve the parent security binding",
    )?;
    Ok(())
}

#[test]
fn cumulative_verifier_checks_both_first_hop_declarations_without_markers() -> TestResult {
    use super::attenuation::{Attenuation, CHIO_DELEGATION_LINK_SCHEMA};
    use super::token::CHIO_CAPABILITY_SCHEMA;
    use crate::crypto::sign_wrapped_for_identity;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Arc::new(Keypair::generate());
    let signer = capability_signer(&issuer);
    let pin = issuer.public_key();
    let pins = core::slice::from_ref(&pin);
    let subject_pin = subject.public_key();
    let mut root_body = token_body("ordinary-root", &pin, &subject_pin, tool_scope(true, None));
    root_body.expires_at = 1_200;
    let anchor = scope_hash(&root_body.scope)?;
    let root = CapabilityToken::sign(root_body, &signer)?;
    assert!(root.verify_signature(&pin)?);
    assert!(cumulative_approval_delegation_marker(&root.scope)?.is_none());
    assert!(verify_cumulative_approval_constraints(&root, pins, None)?.is_empty());
    refused_with(
        verify_cumulative_approval_constraints(&root, pins, Some(&root)),
        "direct cumulative approval capability received unexpected root evidence",
    )?;

    let body = delegated_body(
        &root,
        &subject,
        &delegatee,
        tool_scope(false, None),
        &issuer,
    )?;
    let child = CapabilityToken::sign_attenuated_with_keys(
        narrowed_body(&root, body)?,
        delegator_keys(core::slice::from_ref(&subject_pin)),
        &signer,
    )?;
    assert!(child.verify_signature(&pin)?);
    assert!(child.attenuation_proof.is_some());
    child.validate_chain_binding(&anchor)?;
    assert_eq!(child.expires_at, 1_000);
    assert!(cumulative_approval_delegation_marker(&child.scope)?.is_none());
    assert!(child.delegation_chain[0].cumulative_approval.is_none());
    assert!(child.delegation_chain[0].attenuations.is_empty());
    assert!(child
        .scope_attenuations
        .as_deref()
        .unwrap_or_default()
        .is_empty());
    assert!(verify_cumulative_approval_constraints(&child, pins, Some(&root))?.is_empty());

    // Keep the proof and actual scope fixed. Re-sign the Subject link
    // only when changing its declaration, then authenticate the outer
    // envelope independently of local issuance checks.
    let unreflected = "declared ShortenExpiry step (250) is not reflected in the child; child expires_at 1000 is later than the declared bound";
    let extended = "attenuation step extends expiry to 1201, beyond parent expires_at 1200";
    let steps = |new_expires_at| vec![Attenuation::ShortenExpiry { new_expires_at }];
    for (link_bound, token_bound, refusal) in [
        (Some(1_000), None, None),
        (None, Some(1_000), None),
        (Some(1_100), Some(1_000), None),
        (Some(250), None, Some(unreflected)),
        (None, Some(250), Some(unreflected)),
        (Some(250), Some(1_000), Some(unreflected)),
        (Some(1_000), Some(250), Some(unreflected)),
        (Some(1_201), None, Some(extended)),
        (None, Some(1_201), Some(extended)),
    ] {
        let mut candidate = child.clone();
        let link = &mut candidate.delegation_chain[0];
        if let Some(bound) = link_bound {
            link.attenuations = steps(bound);
            link.signature = sign_wrapped_for_identity(
                &subject_signer(&subject),
                &subject_pin,
                CHIO_DELEGATION_LINK_SCHEMA,
                &link.body(),
            )?
            .0
            .signature;
        }
        assert!(link.verify_signature(&subject_pin)?);
        candidate.scope_attenuations = token_bound.map(steps);
        candidate.signature = sign_wrapped_for_identity(
            &signer,
            &pin,
            CHIO_CAPABILITY_SCHEMA,
            &candidate.signing_body(),
        )?
        .0
        .signature;
        assert!(candidate.verify_signature(&pin)?);
        candidate.validate_chain_binding(&anchor)?;
        let result = verify_cumulative_approval_constraints(&candidate, pins, Some(&root));
        if let Some(reason) = refusal {
            refused_with(result, reason)?;
        } else {
            assert!(result?.is_empty());
        }
    }
    Ok(())
}
