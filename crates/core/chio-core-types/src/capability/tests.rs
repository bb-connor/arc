use alloc::collections::BTreeMap;

use crate::canonical::canonical_json_bytes;
use crate::crypto::{AuthorityRole, KeySet, Keypair, PublicKey, RoleSigner};
use crate::error::{Error, Result};
use crate::runtime_attestation::AttestationVerifierFamily;
use crate::session::SessionAnchorReference;
use alloc::sync::Arc;

use super::attenuation::*;
use super::caveat::GrantSubsetRelation;
use super::features;
use super::features::*;
use super::governance::*;
use super::runtime_attestation::*;
use super::scope::*;
use super::token::*;
use super::trust_policy::*;
use super::workload_identity::*;

#[path = "tests/governed_intents.rs"]
mod governed_intents;
#[path = "tests/governed_provenance.rs"]
mod governed_provenance;
#[path = "tests/token_signing_input.rs"]
mod token_signing_input;

pub(super) fn capability_signer(key: &Arc<Keypair>) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Capability, key.clone())
}

pub(super) fn subject_signer(key: &Arc<Keypair>) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, key.clone())
}

pub(super) fn delegator_keys(keys: &[PublicKey]) -> KeySet {
    KeySet::from_untrusted_keys(keys.iter().cloned()).unwrap()
}

fn make_grant(server: &str, tool: &str, ops: Vec<Operation>) -> ToolGrant {
    ToolGrant {
        server_id: server.to_string(),
        tool_name: tool.to_string(),
        operations: ops,
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

fn make_scope(grants: Vec<ToolGrant>) -> ChioScope {
    ChioScope {
        grants,
        ..ChioScope::default()
    }
}

#[test]
fn capability_token_serde_roundtrip() {
    let kp = Arc::new(Keypair::generate());
    let body = CapabilityTokenBody {
        id: "cap-001".to_string(),
        issuer: kp.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: make_scope(vec![make_grant(
            "srv-a",
            "file_read",
            vec![Operation::Invoke],
        )]),
        issued_at: 1000,
        expires_at: 2000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, &capability_signer(&kp)).unwrap();

    let json = serde_json::to_string_pretty(&token).unwrap();
    let restored: CapabilityToken = serde_json::from_str(&json).unwrap();

    assert_eq!(token.id, restored.id);
    assert_eq!(token.issuer, restored.issuer);
    assert_eq!(token.subject, restored.subject);
    assert_eq!(token.issued_at, restored.issued_at);
    assert_eq!(token.expires_at, restored.expires_at);
    assert_eq!(token.signature.to_text(), restored.signature.to_text());
}

#[test]
fn capability_token_signature_verification() {
    let kp = Arc::new(Keypair::generate());
    let body = CapabilityTokenBody {
        id: "cap-002".to_string(),
        issuer: kp.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: make_scope(vec![make_grant(
            "srv-a",
            "shell_exec",
            vec![Operation::Invoke, Operation::ReadResult],
        )]),
        issued_at: 1000,
        expires_at: 2000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, &capability_signer(&kp)).unwrap();
    assert!(token.verify_signature(&kp.public_key()).unwrap());
}

#[test]
fn wrong_key_signature_fails() {
    let kp = Arc::new(Keypair::generate());
    let other_kp = Keypair::generate();
    let body = CapabilityTokenBody {
        id: "cap-003".to_string(),
        issuer: kp.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: make_scope(vec![]),
        issued_at: 1000,
        expires_at: 2000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let mut token = CapabilityToken::sign(body, &capability_signer(&kp)).unwrap();
    token.issuer = other_kp.public_key().id();
    // The original pin no longer matches. The substituted key cannot verify the signature.
    assert!(matches!(
        token.verify_signature(&kp.public_key()),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(!token.verify_signature(&other_kp.public_key()).unwrap());
}

#[test]
fn time_validation() {
    let kp = Arc::new(Keypair::generate());
    let body = CapabilityTokenBody {
        id: "cap-time".to_string(),
        issuer: kp.public_key().id(),
        subject: kp.public_key().id(),
        scope: make_scope(vec![]),
        issued_at: 1000,
        expires_at: 2000,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, &capability_signer(&kp)).unwrap();

    assert!(token.is_valid_at(1000));
    assert!(token.is_valid_at(1500));
    assert!(token.is_valid_at(1999));
    assert!(!token.is_valid_at(999)); // before issued_at
    assert!(!token.is_valid_at(2000)); // at expires_at (exclusive)
    assert!(!token.is_valid_at(3000)); // after expires_at

    assert!(token.is_expired_at(2000));
    assert!(token.is_expired_at(3000));
    assert!(!token.is_expired_at(1999));

    assert!(token.validate_time(1500).is_ok());
    assert!(token.validate_time(999).is_err());
    assert!(token.validate_time(2000).is_err());
}

#[test]
fn scope_subset_same() {
    let scope = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    assert!(scope.is_subset_of(&scope));
}

#[test]
fn scope_subset_fewer_grants() {
    let parent = make_scope(vec![
        make_grant("a", "t1", vec![Operation::Invoke]),
        make_grant("a", "t2", vec![Operation::Invoke]),
    ]);
    let child = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    assert!(child.is_subset_of(&parent));
    assert!(!parent.is_subset_of(&child));
}

#[test]
fn scope_subset_fewer_operations() {
    let parent = make_scope(vec![make_grant(
        "a",
        "t1",
        vec![Operation::Invoke, Operation::ReadResult],
    )]);
    let child = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    assert!(child.is_subset_of(&parent));
    assert!(!parent.is_subset_of(&child));
}

#[test]
fn scope_not_subset_different_server() {
    let parent = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    let child = make_scope(vec![make_grant("b", "t1", vec![Operation::Invoke])]);
    assert!(!child.is_subset_of(&parent));
}

#[test]
fn scope_not_subset_different_tool() {
    let parent = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    let child = make_scope(vec![make_grant("a", "t2", vec![Operation::Invoke])]);
    assert!(!child.is_subset_of(&parent));
}

#[test]
fn scope_subset_wildcard_tool() {
    let parent = make_scope(vec![make_grant("a", "*", vec![Operation::Invoke])]);
    let child = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    assert!(child.is_subset_of(&parent));
}

#[test]
fn grant_subset_with_invocation_budget() {
    let parent = ToolGrant {
        server_id: "a".to_string(),
        tool_name: "t1".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: Some(10),
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    let child_ok = ToolGrant {
        max_invocations: Some(5),
        ..parent.clone()
    };
    let child_exceed = ToolGrant {
        max_invocations: Some(20),
        ..parent.clone()
    };
    let child_none = ToolGrant {
        max_invocations: None,
        ..parent.clone()
    };

    assert!(child_ok.is_subset_of(&parent));
    assert!(!child_exceed.is_subset_of(&parent));
    assert!(!child_none.is_subset_of(&parent)); // uncapped child of capped parent
}

#[test]
fn grant_subset_with_constraints() {
    let parent = ToolGrant {
        server_id: "a".to_string(),
        tool_name: "t1".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![Constraint::PathPrefix("/app".to_string())],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    // Child has parent's constraint + an extra one (more restrictive)
    let child = ToolGrant {
        constraints: vec![
            Constraint::PathPrefix("/app".to_string()),
            Constraint::MaxLength(1024),
        ],
        ..parent.clone()
    };
    // Child missing parent's constraint (less restrictive)
    let bad_child = ToolGrant {
        constraints: vec![Constraint::MaxLength(1024)],
        ..parent.clone()
    };

    assert!(child.is_subset_of(&parent));
    assert!(!bad_child.is_subset_of(&parent));
}

#[test]
fn grant_subset_with_wildcard_server() {
    let parent = ToolGrant {
        server_id: "*".to_string(),
        tool_name: "read_file".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };
    let child = ToolGrant {
        server_id: "filesystem".to_string(),
        tool_name: "read_file".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    };

    assert!(child.is_subset_of(&parent));
}

#[test]
fn validate_attenuation_ok() {
    let parent = make_scope(vec![
        make_grant("a", "t1", vec![Operation::Invoke, Operation::ReadResult]),
        make_grant("a", "t2", vec![Operation::Invoke]),
    ]);
    let child = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    assert!(validate_attenuation(&parent, &child).is_ok());
}

#[test]
fn validate_attenuation_escalation_fails() {
    let parent = make_scope(vec![make_grant("a", "t1", vec![Operation::Invoke])]);
    let child = make_scope(vec![make_grant(
        "a",
        "t1",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    assert!(validate_attenuation(&parent, &child).is_err());
}

#[test]
fn attenuated_capability_schema_and_budget_fail_closed() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let parent = make_scope(vec![make_grant(
        "srv",
        "tool",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let child = make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]);
    let witness = compute_attenuation_witness(&parent, &child).unwrap();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent).unwrap(),
        child_scope_hash: scope_hash(&child).unwrap(),
        normalized_subset_proof: witness,
    };
    let body = CapabilityTokenBody {
        id: "cap-attenuated".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: child,
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: body.clone(),
            caveats: vec![],
            scope_attenuations: vec![Attenuation::RemoveOperation {
                server_id: "srv".to_string(),
                tool_name: "tool".to_string(),
                operation: Operation::ReadResult,
            }],
            attenuation_proof: proof.clone(),
            budget_share_bps: Some(5_000),
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    assert_eq!(token.schema, CHIO_CAPABILITY_SCHEMA);
    assert!(token.verify_signature(&issuer.public_key()).unwrap());

    let mut bad_schema = token.clone();
    bad_schema.schema = "chio.capability.v999".to_string();
    assert!(bad_schema.verify_signature(&issuer.public_key()).is_err());

    let bad_budget = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: Some(10_001),
        },
        &capability_signer(&issuer),
    );
    assert!(bad_budget.is_err());
}

#[test]
fn attenuated_capability_chain_binding_feature_disabled_fails_closed() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let scope = ChioScope::default();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&scope).unwrap(),
        child_scope_hash: scope_hash(&scope).unwrap(),
        normalized_subset_proof: compute_attenuation_witness(&scope, &scope).unwrap(),
    };
    let body = CapabilityTokenBody {
        id: "cap-attenuated-disabled-chain-binding".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope,
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    let mut negotiated = CapabilityNegotiation::t1_default();
    negotiated
        .features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);

    let err = token
        .validate_chain_binding_with_features(
            &scope_hash(&ChioScope::default()).unwrap(),
            &negotiated,
        )
        .expect_err("disabled chain binding must reject attenuated tokens");
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

#[test]
fn attenuated_capability_requires_attenuation_proof() -> Result<()> {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let parent = make_scope(vec![make_grant(
        "srv",
        "tool",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let child = make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]);
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent)?,
        child_scope_hash: scope_hash(&child)?,
        normalized_subset_proof: compute_attenuation_witness(&parent, &child)?,
    };
    let body = CapabilityTokenBody {
        id: "cap-attenuated".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: child,
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let mut token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: Some(10_000),
        },
        &capability_signer(&issuer),
    )?;
    token.attenuation_proof = None;

    assert!(token.verify_signature(&issuer.public_key()).is_err());
    Ok(())
}

#[test]
fn empty_child_scope_attenuation_proof_survives_serialization() -> Result<()> {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let parent = make_scope(vec![make_grant(
        "srv",
        "tool",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let child = ChioScope::default();
    let proof = AttenuationProof {
        parent_scope_hash: scope_hash(&parent)?,
        child_scope_hash: scope_hash(&child)?,
        normalized_subset_proof: compute_attenuation_witness(&parent, &child)?,
    };
    let body = CapabilityTokenBody {
        id: "cap-empty-child".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: child,
        issued_at: 10,
        expires_at: 20,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        &capability_signer(&issuer),
    )?;

    let value = serde_json::to_value(&token)?;
    assert!(value.get("attenuation_proof").is_some());
    Ok(())
}

#[test]
fn attenuation_proof_validation_rejects_non_subset_scope() -> Result<()> {
    let parent = ChioScope::default();
    let child = make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]);
    let witness = AttenuationWitness {
        normalized_parent_scope: canonical_scope_string(&parent)?,
        normalized_child_scope: canonical_scope_string(&child)?,
        subset_relations: vec![GrantSubsetRelation {
            grant_kind: "tool".to_string(),
            child_index: 0,
            parent_index: 0,
            subset: true,
        }],
        restricted_predicates: vec![],
        aggregate_budget: None,
        cumulative_approval: None,
    };

    let parent_hash = scope_hash(&parent)?;
    let child_hash = scope_hash(&child)?;
    assert!(validate_attenuation_proof(&parent_hash, &child_hash, &witness).is_err());
    Ok(())
}

#[test]
fn capability_negotiation_intersection_rejects_malformed_feature() {
    let local = CapabilityNegotiation::t1_default();
    let remote = CapabilityNegotiation::v1_default();
    let negotiated = local.negotiated_with(&remote).unwrap();
    assert_eq!(negotiated.schema, CHIO_CAPABILITIES_SCHEMA);

    let mut malformed = CapabilityNegotiation::t1_default();
    malformed.features.insert("bad feature".to_string(), true);
    assert!(local.negotiated_with(&malformed).is_err());
}

#[test]
fn capability_negotiation_preserves_explicit_disabled_features() {
    let local = CapabilityNegotiation::t1_default();
    let mut remote = CapabilityNegotiation::t1_default();
    remote
        .features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);

    let negotiated = local.negotiated_with(&remote).unwrap();

    assert_eq!(negotiated.schema, CHIO_CAPABILITIES_SCHEMA);
    assert_eq!(
        negotiated
            .features
            .get(features::DELEGATION_CHAIN_BINDING)
            .copied(),
        Some(false)
    );
}

#[test]
fn chain_binding_disabled_does_not_reject_v1_tokens() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-v1".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 10,
            expires_at: 20,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    let mut negotiated = CapabilityNegotiation::t1_default();
    negotiated
        .features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);

    token
        .validate_chain_binding_with_features(
            &scope_hash(&ChioScope::default()).unwrap(),
            &negotiated,
        )
        .unwrap();
}

fn plain_delegation_scope() -> ChioScope {
    make_scope(vec![make_grant(
        "srv",
        "tool",
        vec![Operation::Invoke, Operation::Delegate],
    )])
}

fn sign_plain_delegation(
    issuer: &Arc<Keypair>,
    subject: &PublicKey,
    scope: ChioScope,
) -> Result<CapabilityToken> {
    let delegator = Arc::new(Keypair::generate());
    let parent_link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "cap-parent".to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.id(),
            attenuations: vec![],
            timestamp: 100,
            scope_hash: scope_hash(&scope).unwrap(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(&delegator),
    )
    .unwrap();

    CapabilityToken::sign_with_keys(
        CapabilityTokenBody {
            id: "cap-delegated-passthrough".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.id(),
            scope,
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![parent_link],
            aggregate_invocation_budget: None,
        },
        delegator_keys(&[delegator.public_key()]),
        &capability_signer(issuer),
    )
}

#[test]
fn plain_delegation_rejects_an_empty_scope() {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let err =
        sign_plain_delegation(&issuer, &subject.public_key(), ChioScope::default()).unwrap_err();
    assert!(matches!(
        err,
        Error::AttenuationViolation { reason }
            if reason == "parent capability scope does not authorize delegation"
    ));
}

#[test]
fn plain_delegated_token_without_attenuation_proof_verifies_and_skips_chain_binding() {
    // A plain pass-through delegation that introduces no
    // new attenuation must not trigger the chain-binding requirement.
    // The leaf token is signed by its issuer, each `DelegationLink`
    // carries its own signature, and the chain connectivity invariants
    // hold via `validate_delegation_chain`. Requiring an
    // `attenuation_proof` in this shape would make every plain mobile/
    // context delegation flow unverifiable while adding no soundness.
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();

    let scope = plain_delegation_scope();
    let trusted_scope_hash = scope_hash(&scope).unwrap();
    let token = sign_plain_delegation(&issuer, &subject.public_key(), scope).unwrap();
    assert!(token.attenuation_proof.is_none());

    // A plain pass-through delegation should not require chain binding.
    assert!(
        !token.requires_chain_binding(),
        "plain delegation without new attenuation must not require chain binding"
    );

    // The leaf-token signature still verifies and the chain links still
    // validate independently.
    assert!(token.verify_signature(&issuer.public_key()).unwrap());
    validate_delegation_chain(
        &token.delegation_chain,
        None,
        &issuer.public_key().id(),
        token.keys.as_ref(),
    )
    .unwrap();

    // The chain-binding entry point is a no-op for non-attenuated tokens.
    token.validate_chain_binding(&trusted_scope_hash).unwrap();

    // Even when the peer disables `delegation_chain_binding`, a plain
    // pass-through delegation must still verify: there is no attenuation
    // for the rule to bind against.
    let mut negotiated = CapabilityNegotiation::t1_default();
    negotiated
        .features
        .insert(features::DELEGATION_CHAIN_BINDING.to_string(), false);
    token
        .validate_chain_binding_with_features(&trusted_scope_hash, &negotiated)
        .unwrap();
}

#[test]
fn requires_chain_binding_tracks_only_new_attenuation() {
    // `requires_chain_binding` must reflect that the token introduces
    // new narrowing relative to its parent. `delegation_chain` alone
    // does NOT introduce narrowing; an explicit `attenuation_proof`,
    // non-empty `scope_attenuations`, or a `budget_share_bps` value
    // do.
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();

    let plain_token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-plain".to_string(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: ChioScope::default(),
            issued_at: 100,
            expires_at: 200,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    assert!(!plain_token.requires_chain_binding());

    let delegated_token =
        sign_plain_delegation(&issuer, &subject.public_key(), plain_delegation_scope()).unwrap();
    assert!(delegated_token
        .verify_signature(&issuer.public_key())
        .unwrap());
    assert!(
        !delegated_token.requires_chain_binding(),
        "pass-through delegation does not introduce new attenuation"
    );

    // budget_share_bps narrows the parent's budget: chain binding fires.
    let mut budget_narrowed = delegated_token.clone();
    budget_narrowed.budget_share_bps = Some(5_000);
    assert!(budget_narrowed.requires_chain_binding());

    // A non-empty scope_attenuations list also fires chain binding.
    let mut scope_narrowed = delegated_token.clone();
    scope_narrowed.scope_attenuations = Some(vec![Attenuation::ShortenExpiry {
        new_expires_at: 150,
    }]);
    assert!(scope_narrowed.requires_chain_binding());
}

fn make_signed_link(
    capability_id: &str,
    delegator_kp: &Arc<Keypair>,
    delegatee: &PublicKey,
    timestamp: u64,
) -> DelegationLink {
    let body = DelegationLinkBody {
        capability_id: capability_id.to_string(),
        delegator: delegator_kp.public_key().id(),
        delegatee: delegatee.id(),
        attenuations: vec![],
        timestamp,
        scope_hash: scope_hash(&ChioScope::default()).unwrap(),
        aggregate_budget: None,
        cumulative_approval: None,
    };
    DelegationLink::sign(body, &subject_signer(delegator_kp)).unwrap()
}

#[test]
fn delegation_chain_valid() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();

    let link1 = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 100);
    let link2 = make_signed_link("cap-b", &kp_b, &kp_c.public_key(), 200);

    let issuer = Keypair::generate().public_key().id();
    let keys = delegator_keys(&[kp_a.public_key(), kp_b.public_key()]);
    assert!(validate_delegation_chain(&[link1, link2], None, &issuer, Some(&keys)).is_ok());
}

#[test]
fn delegation_chain_broken_connectivity() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Arc::new(Keypair::generate());
    let kp_d = Keypair::generate();

    // link1: A -> B, link2: C -> D (not connected)
    let link1 = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 100);
    let link2 = make_signed_link("cap-c", &kp_c, &kp_d.public_key(), 200);

    let issuer = Keypair::generate().public_key().id();
    let keys = delegator_keys(&[kp_a.public_key(), kp_c.public_key()]);
    let err = validate_delegation_chain(&[link1, link2], None, &issuer, Some(&keys)).unwrap_err();
    assert!(err.to_string().contains("does not match"));
}

#[test]
fn delegation_chain_non_monotonic_timestamps() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();

    let link1 = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 200);
    let link2 = make_signed_link("cap-b", &kp_b, &kp_c.public_key(), 100); // earlier!

    let issuer = Keypair::generate().public_key().id();
    let keys = delegator_keys(&[kp_a.public_key(), kp_b.public_key()]);
    let err = validate_delegation_chain(&[link1, link2], None, &issuer, Some(&keys)).unwrap_err();
    assert!(err.to_string().contains("precedes"));
}

#[test]
fn delegation_chain_exceeds_depth() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();

    let link1 = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 100);
    let link2 = make_signed_link("cap-b", &kp_b, &kp_c.public_key(), 200);

    let issuer = Keypair::generate().public_key().id();
    let keys = delegator_keys(&[kp_a.public_key(), kp_b.public_key()]);
    let err =
        validate_delegation_chain(&[link1, link2], Some(1), &issuer, Some(&keys)).unwrap_err();
    assert!(err.to_string().contains("exceeds maximum"));
}

#[test]
fn delegation_chain_invalid_signature() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();

    let mut link1 = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 100);
    // Tamper: change the delegatee after signing
    link1.delegatee = kp_c.public_key().id();

    let issuer = Keypair::generate().public_key().id();
    let keys = delegator_keys(&[kp_a.public_key()]);
    let err = validate_delegation_chain(&[link1], None, &issuer, Some(&keys)).unwrap_err();
    assert!(err.to_string().contains("signature invalid"));
}

#[test]
fn delegation_link_serde_roundtrip() {
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let link = make_signed_link("cap-a", &kp_a, &kp_b.public_key(), 12345);

    let json = serde_json::to_string_pretty(&link).unwrap();
    let restored: DelegationLink = serde_json::from_str(&json).unwrap();

    assert_eq!(link.capability_id, restored.capability_id);
    assert_eq!(link.delegator, restored.delegator);
    assert_eq!(link.delegatee, restored.delegatee);
    assert_eq!(link.timestamp, restored.timestamp);
    assert_eq!(link.signature.to_text(), restored.signature.to_text());
}

#[test]
fn constraint_serde_roundtrip() {
    let constraints = vec![
        Constraint::PathPrefix("/app/src".to_string()),
        Constraint::DomainExact("api.example.com".to_string()),
        Constraint::DomainGlob("*.example.com".to_string()),
        Constraint::RegexMatch(r"^[a-z]+$".to_string()),
        Constraint::MaxLength(1024),
        Constraint::GovernedIntentRequired,
        Constraint::RequireApprovalAbove {
            threshold_units: 500,
        },
        Constraint::SellerExact("merchant.example".to_string()),
        Constraint::MinimumRuntimeAssurance(RuntimeAssuranceTier::Attested),
        Constraint::MinimumAutonomyTier(GovernedAutonomyTier::Delegated),
        Constraint::Custom("category".to_string(), "read-only".to_string()),
    ];

    let json = serde_json::to_string_pretty(&constraints).unwrap();
    let restored: Vec<Constraint> = serde_json::from_str(&json).unwrap();
    assert_eq!(constraints, restored);
}

#[test]
fn active_response_intent_checks_plan_body_hash_and_effect_order() {
    let executor = Keypair::generate();
    let canonical_plan_body = serde_json::json!({
        "actionId": "response-1",
        "effects": ["restrict_egress", "suspend_session"]
    });
    let plan_body_hash =
        GovernedResponsePlanIntentBody::plan_body_hash(&canonical_plan_body).unwrap();
    let intent = GovernedTransactionIntent {
        id: "response-1".to_string(),
        server_id: ACTIVE_RESPONSE_SERVER_ID.to_string(),
        tool_name: "apply_plan".to_string(),
        purpose: "contain compromised session".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: GovernedTransactionIntentBody::ActiveResponsePlan(Box::new(
            GovernedResponsePlanIntentBody {
                plan_schema: GOVERNED_RESPONSE_PLAN_SCHEMA.to_string(),
                plan_id: "response-1".to_string(),
                operator_capability_id: "operator-capability-1".to_string(),
                operator_capability_hash: "a".repeat(64),
                operator_capability_expires_at: 2_000,
                executor_subject: executor.public_key(),
                canonical_plan_body,
                plan_body_hash,
                target_binding: serde_json::json!({"sessionId": "session-1"}),
                ordered_effects: vec![
                    GovernedResponseEffect::RestrictEgress,
                    GovernedResponseEffect::SuspendSession,
                ],
                expires_at: 1_900,
                rollback_binding: serde_json::json!({"mode": "remove_contributions"}),
            },
        )),
    };

    let original_hash = intent.binding_hash().unwrap();
    let mut reordered = intent.clone();
    if let GovernedTransactionIntentBody::ActiveResponsePlan(plan) = &mut reordered.body {
        plan.ordered_effects.reverse();
    }
    assert_ne!(original_hash, reordered.binding_hash().unwrap());

    let mut mismatched = intent;
    if let GovernedTransactionIntentBody::ActiveResponsePlan(plan) = &mut mismatched.body {
        plan.canonical_plan_body["actionId"] = serde_json::json!("response-2");
    }
    assert!(mismatched.binding_hash().is_err());
}

#[test]
fn metered_billing_quote_validity_window_respects_optional_expiry() {
    let quote = MeteredBillingQuote {
        quote_id: "quote-1".to_string(),
        provider: "meter.chio".to_string(),
        billing_unit: "1k_tokens".to_string(),
        quoted_units: 8,
        quoted_cost: MonetaryAmount {
            units: 125,
            currency: "USD".to_string(),
        },
        issued_at: 100,
        expires_at: Some(200),
    };

    assert!(!quote.is_valid_at(99));
    assert!(quote.is_valid_at(100));
    assert!(quote.is_valid_at(199));
    assert!(!quote.is_valid_at(200));
}

#[test]
fn governed_approval_token_signature_roundtrip() {
    let approver = Keypair::generate();
    let subject = Keypair::generate();
    let body = GovernedApprovalTokenBody {
        id: "approval-1".to_string(),
        approver: approver.public_key(),
        subject: subject.public_key(),
        governed_intent_hash: "intent-hash".to_string(),
        request_id: "req-1".to_string(),
        threshold_proposal_hash: None,
        issued_at: 1000,
        expires_at: 2000,
        decision: GovernedApprovalDecision::Approved,
    };

    let token = GovernedApprovalToken::sign(body, &approver).unwrap();
    let artifact_digest = token.artifact_digest().unwrap();
    let mut changed_token = token.clone();
    changed_token.request_id = "req-2".to_string();

    assert!(token.verify_integrity_embedded_key().unwrap());
    assert!(token.is_valid_at(1500));
    assert!(!token.is_valid_at(2000));
    assert_eq!(token.subject, subject.public_key());
    assert_ne!(artifact_digest, changed_token.artifact_digest().unwrap());
}

#[test]
fn governed_upstream_call_chain_proof_roundtrip_and_context_extraction() {
    let signer = Keypair::generate();
    let subject = Keypair::generate();
    let proof = GovernedUpstreamCallChainProof::sign(
        GovernedUpstreamCallChainProofBody {
            signer: signer.public_key(),
            subject: subject.public_key(),
            chain_id: "chain-proof-1".to_string(),
            parent_request_id: "req-parent-proof-1".to_string(),
            parent_receipt_id: Some("rc-parent-proof-1".to_string()),
            origin_subject: "origin-subject".to_string(),
            delegator_subject: "delegator-subject".to_string(),
            issued_at: 1000,
            expires_at: 2000,
        },
        &signer,
    )
    .unwrap();
    let intent = GovernedTransactionIntent {
        id: "intent-proof-1".to_string(),
        server_id: "srv-pay".to_string(),
        tool_name: "charge".to_string(),
        purpose: "pay supplier".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(GovernedCallChainContext {
            chain_id: "chain-proof-1".to_string(),
            parent_request_id: "req-parent-proof-1".to_string(),
            parent_receipt_id: Some("rc-parent-proof-1".to_string()),
            origin_subject: "origin-subject".to_string(),
            delegator_subject: "delegator-subject".to_string(),
        }),
        autonomy: None,
        context: Some(serde_json::json!({
            GOVERNED_CALL_CHAIN_UPSTREAM_PROOF_CONTEXT_KEY: proof.clone(),
            "note": "preserve-other-context"
        })),
        body: GovernedTransactionIntentBody::ToolInvocation,
    };

    assert!(proof.verify_integrity_embedded_key().unwrap());
    assert!(proof.is_valid_at(1500));
    assert!(!proof.is_valid_at(2000));
    assert!(proof.matches_context(intent.call_chain.as_ref().unwrap()));
    assert_eq!(intent.upstream_call_chain_proof().unwrap(), Some(proof));
}

#[test]
fn call_chain_continuation_token_roundtrip_and_matching_helpers() {
    let signer = Keypair::generate();
    let subject = Keypair::generate();
    let session_anchor = SessionAnchorReference::new("anchor-1", "anchor-hash-1");
    let call_chain = GovernedCallChainContext {
        chain_id: "chain-cont-1".to_string(),
        parent_request_id: "req-parent-cont-1".to_string(),
        parent_receipt_id: Some("rc-parent-cont-1".to_string()),
        origin_subject: "origin-subject".to_string(),
        delegator_subject: "delegator-subject".to_string(),
    };
    let token = CallChainContinuationToken::sign(
        CallChainContinuationTokenBody {
            schema: CHIO_CALL_CHAIN_CONTINUATION_SCHEMA.to_string(),
            token_id: "continuation-1".to_string(),
            signer: signer.public_key(),
            subject: subject.public_key(),
            chain_id: call_chain.chain_id.clone(),
            parent_request_id: call_chain.parent_request_id.clone(),
            parent_receipt_id: call_chain.parent_receipt_id.clone(),
            parent_receipt_hash: Some("receipt-hash-1".to_string()),
            parent_session_anchor: Some(session_anchor.clone()),
            current_subject: subject.public_key().to_text(),
            delegator_subject: call_chain.delegator_subject.clone(),
            origin_subject: call_chain.origin_subject.clone(),
            parent_capability_id: Some("cap-parent-1".to_string()),
            delegation_link_hash: Some("delegation-link-hash-1".to_string()),
            governed_intent_hash: Some("intent-hash-1".to_string()),
            audience: Some(CallChainContinuationAudience {
                server_id: "srv-pay".to_string(),
                tool_name: "charge".to_string(),
            }),
            nonce: Some("nonce-1".to_string()),
            issued_at: 1000,
            expires_at: 2000,
        },
        &signer,
    )
    .unwrap();
    let intent = GovernedTransactionIntent {
        id: "intent-cont-1".to_string(),
        server_id: "srv-pay".to_string(),
        tool_name: "charge".to_string(),
        purpose: "pay supplier".to_string(),
        max_amount: None,
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: Some(call_chain.clone()),
        autonomy: None,
        context: Some(serde_json::json!({
            GOVERNED_CALL_CHAIN_CONTINUATION_CONTEXT_KEY: token.clone()
        })),
        body: GovernedTransactionIntentBody::ToolInvocation,
    };

    assert!(token.verify_integrity_embedded_key().unwrap());
    assert!(token.matches_context(&call_chain));
    assert!(token.matches_session_anchor(&session_anchor));
    assert!(token.matches_target("srv-pay", "charge"));
    assert!(token.matches_intent_hash("intent-hash-1"));
    assert!(token.matches_subject(&subject.public_key()));
    assert_eq!(
        intent.explicit_continuation_token().unwrap(),
        Some(token.clone())
    );
    assert_eq!(intent.continuation_token().unwrap(), Some(token));
}

#[test]
fn runtime_attestation_evidence_validity_window_is_half_open() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Verified,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: None,
    };

    assert!(!attestation.is_valid_at(99));
    assert!(attestation.is_valid_at(100));
    assert!(attestation.is_valid_at(199));
    assert!(!attestation.is_valid_at(200));
}

#[test]
fn workload_identity_parses_spiffe_uri() {
    let workload = WorkloadIdentity::parse_spiffe_uri("spiffe://prod.chio/payments/worker")
        .expect("parse SPIFFE workload identity");

    assert_eq!(workload.scheme, WorkloadIdentityScheme::Spiffe);
    assert_eq!(workload.credential_kind, WorkloadCredentialKind::Uri);
    assert_eq!(workload.trust_domain, "prod.chio");
    assert_eq!(workload.path, "/payments/worker");
}

#[test]
fn workload_identity_rejects_invalid_spiffe_variants() {
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri(" "),
        Err(WorkloadIdentityError::EmptyUri)
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("spiffe://prod.chio/payments/worker?version=1"),
        Err(WorkloadIdentityError::InvalidSuffix)
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("https://prod.chio/payments/worker"),
        Err(WorkloadIdentityError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("spiffe://user@prod.chio/payments/worker"),
        Err(WorkloadIdentityError::InvalidAuthority)
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("spiffe:///payments/worker"),
        Err(WorkloadIdentityError::MissingTrustDomain)
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("spiffe://prod.chio/payments//worker"),
        Err(WorkloadIdentityError::InvalidPath(_))
    ));
    assert!(matches!(
        WorkloadIdentity::parse_spiffe_uri("%%%"),
        Err(WorkloadIdentityError::MalformedUri(_))
    ));
}

#[test]
fn runtime_attestation_normalizes_spiffe_runtime_identity() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: Some("spiffe://prod.chio/payments/worker".to_string()),
        workload_identity: None,
        claims: None,
    };

    let workload = attestation
        .normalized_workload_identity()
        .expect("normalize workload identity")
        .expect("workload identity present");
    assert_eq!(workload.trust_domain, "prod.chio");
    assert_eq!(workload.path, "/payments/worker");
}

#[test]
fn runtime_attestation_rejects_conflicting_explicit_workload_identity() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: Some("spiffe://prod.chio/payments/worker".to_string()),
        workload_identity: Some(WorkloadIdentity {
            scheme: WorkloadIdentityScheme::Spiffe,
            credential_kind: WorkloadCredentialKind::X509Svid,
            uri: "spiffe://dev.chio/payments/worker".to_string(),
            trust_domain: "dev.chio".to_string(),
            path: "/payments/worker".to_string(),
        }),
        claims: None,
    };

    let error = attestation
        .validate_workload_identity_binding()
        .expect_err("conflicting workload identities should fail");
    assert!(error.to_string().contains("trust_domain"));
}

#[test]
fn workload_identity_validation_and_runtime_identity_conflicts_cover_remaining_paths() {
    let identity = WorkloadIdentity {
        scheme: WorkloadIdentityScheme::Spiffe,
        credential_kind: WorkloadCredentialKind::Uri,
        uri: "spiffe://prod.chio/payments/worker".to_string(),
        trust_domain: "prod.chio".to_string(),
        path: "/payments/other".to_string(),
    };
    assert!(matches!(
        identity.validate(),
        Err(WorkloadIdentityError::Conflict { field: "path", .. })
    ));

    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: Some("   ".to_string()),
        workload_identity: None,
        claims: None,
    };
    assert!(matches!(
        attestation.normalized_workload_identity(),
        Err(WorkloadIdentityError::EmptyRuntimeIdentity)
    ));

    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: Some("//compute.googleapis.com/projects/demo".to_string()),
        workload_identity: Some(WorkloadIdentity {
            scheme: WorkloadIdentityScheme::Spiffe,
            credential_kind: WorkloadCredentialKind::Uri,
            uri: "spiffe://prod.chio/payments/worker".to_string(),
            trust_domain: "prod.chio".to_string(),
            path: "/payments/worker".to_string(),
        }),
        claims: None,
    };
    assert!(matches!(
        attestation.normalized_workload_identity(),
        Err(WorkloadIdentityError::OpaqueRuntimeIdentityConflict(_))
    ));

    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.v1".to_string(),
        verifier: "verifier.chio".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: Some(WorkloadIdentity {
            scheme: WorkloadIdentityScheme::Spiffe,
            credential_kind: WorkloadCredentialKind::Uri,
            uri: "spiffe://prod.chio/payments/worker".to_string(),
            trust_domain: "prod.chio".to_string(),
            path: "/payments/worker".to_string(),
        }),
        claims: None,
    };
    let normalized = attestation
        .normalized_workload_identity()
        .expect("explicit workload identity should normalize")
        .expect("workload identity should exist");
    assert_eq!(normalized.trust_domain, "prod.chio");
}

#[test]
fn runtime_attestation_trust_policy_rebinds_effective_tier() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test/".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "attestationType": "sgx"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: Some(60),
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: BTreeMap::new(),
        }],
    };

    let resolved = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect("resolve effective tier");
    assert_eq!(resolved.raw_tier, RuntimeAssuranceTier::Attested);
    assert_eq!(resolved.effective_tier, RuntimeAssuranceTier::Verified);
    assert_eq!(resolved.matched_rule.as_deref(), Some("azure-contoso"));
}

#[test]
fn runtime_attestation_trust_policy_rejects_stale_verified_evidence() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 400,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "attestationType": "sgx"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: Some(30),
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: BTreeMap::new(),
        }],
    };

    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("stale evidence should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::EvidenceTooOld { .. }
    ));
}

#[test]
fn runtime_attestation_trust_policy_rejects_disallowed_attestation_type() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "attestationType": "sev_snp"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: None,
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: BTreeMap::new(),
        }],
    };

    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("unexpected attestation type should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::DisallowedAttestationType { .. }
    ));
}

#[test]
fn runtime_attestation_trust_policy_rejects_untrusted_verifier() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.untrusted.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: None,
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: None,
            allowed_attestation_types: Vec::new(),
            required_assertions: BTreeMap::new(),
        }],
    };

    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("untrusted verifier should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::UntrustedEvidence { .. }
    ));
}

#[test]
fn runtime_attestation_trust_policy_matches_google_family_and_required_assertions() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
        verifier: "https://confidentialcomputing.googleapis.com".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest-google".to_string(),
        runtime_identity: Some(
            "//compute.googleapis.com/projects/demo/zones/us-central1-a/instances/vm-1".to_string(),
        ),
        workload_identity: None,
        claims: Some(serde_json::json!({
            "googleAttestation": {
                "attestationType": "confidential_vm",
                "hardwareModel": "GCP_AMD_SEV",
                "secureBoot": "enabled"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "google-confidential".to_string(),
            schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
            verifier: "https://confidentialcomputing.googleapis.com".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::GoogleAttestation),
            max_evidence_age_seconds: Some(60),
            allowed_attestation_types: vec!["confidential_vm".to_string()],
            required_assertions: BTreeMap::from([
                ("hardwareModel".to_string(), "GCP_AMD_SEV".to_string()),
                ("secureBoot".to_string(), "enabled".to_string()),
            ]),
        }],
    };

    let resolved = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect("google attestation should satisfy appraisal-aware trust policy");
    assert_eq!(resolved.effective_tier, RuntimeAssuranceTier::Verified);
    assert_eq!(
        resolved.matched_rule.as_deref(),
        Some("google-confidential")
    );
}

#[test]
fn runtime_attestation_trust_policy_rejects_missing_required_assertion() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
        verifier: "https://confidentialcomputing.googleapis.com".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest-google".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "googleAttestation": {
                "attestationType": "confidential_vm",
                "hardwareModel": "GCP_AMD_SEV"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "google-confidential".to_string(),
            schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
            verifier: "https://confidentialcomputing.googleapis.com".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::GoogleAttestation),
            max_evidence_age_seconds: Some(60),
            allowed_attestation_types: vec!["confidential_vm".to_string()],
            required_assertions: BTreeMap::from([(
                "secureBoot".to_string(),
                "enabled".to_string(),
            )]),
        }],
    };

    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("missing secureBoot assertion should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::MissingAssertion { .. }
    ));
}

#[test]
fn runtime_attestation_trust_policy_covers_remaining_fail_closed_paths() {
    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
        verifier: "https://maa.contoso.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "azureMaa": {
                "secureBoot": "enabled"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "azure-contoso".to_string(),
            schema: "chio.runtime-attestation.azure-maa.jwt.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::AzureMaa),
            max_evidence_age_seconds: None,
            allowed_attestation_types: vec!["sgx".to_string()],
            required_assertions: BTreeMap::new(),
        }],
    };
    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("missing attestationType should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::MissingAttestationType { .. }
    ));

    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
        verifier: "https://confidentialcomputing.googleapis.com".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest-google".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: Some(serde_json::json!({
            "googleAttestation": {
                "attestationType": "confidential_vm",
                "hardwareModel": "GCP_INTEL_TDX",
                "secureBoot": "enabled"
            }
        })),
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "google-confidential".to_string(),
            schema: "chio.runtime-attestation.google-confidential-vm.jwt.v1".to_string(),
            verifier: "https://confidentialcomputing.googleapis.com".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: Some(AttestationVerifierFamily::GoogleAttestation),
            max_evidence_age_seconds: None,
            allowed_attestation_types: vec!["confidential_vm".to_string()],
            required_assertions: BTreeMap::from([(
                "hardwareModel".to_string(),
                "GCP_AMD_SEV".to_string(),
            )]),
        }],
    };
    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("mismatched required assertion should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::AssertionMismatch { .. }
    ));

    let attestation = RuntimeAttestationEvidence {
        schema: "chio.runtime-attestation.unsupported.v1".to_string(),
        verifier: "https://maa.contoso.test".to_string(),
        tier: RuntimeAssuranceTier::Attested,
        issued_at: 100,
        expires_at: 200,
        evidence_sha256: "digest".to_string(),
        runtime_identity: None,
        workload_identity: None,
        claims: None,
    };
    let policy = AttestationTrustPolicy {
        rules: vec![AttestationTrustRule {
            name: "unsupported".to_string(),
            schema: "chio.runtime-attestation.unsupported.v1".to_string(),
            verifier: "https://maa.contoso.test".to_string(),
            effective_tier: RuntimeAssuranceTier::Verified,
            verifier_family: None,
            max_evidence_age_seconds: None,
            allowed_attestation_types: Vec::new(),
            required_assertions: BTreeMap::new(),
        }],
    };
    let error = attestation
        .resolve_effective_runtime_assurance(Some(&policy), 150)
        .expect_err("unsupported evidence schema should fail closed");
    assert!(matches!(
        error,
        AttestationTrustError::UnsupportedEvidence { .. }
    ));
}

#[test]
fn operation_serde_roundtrip() {
    let ops = vec![
        Operation::Invoke,
        Operation::ReadResult,
        Operation::Delegate,
    ];
    let json = serde_json::to_string(&ops).unwrap();
    let restored: Vec<Operation> = serde_json::from_str(&json).unwrap();
    assert_eq!(ops, restored);
}

#[test]
fn attenuation_serde_roundtrip() {
    let attenuations = vec![
        Attenuation::RemoveTool {
            server_id: "srv".to_string(),
            tool_name: "danger".to_string(),
        },
        Attenuation::RemoveOperation {
            server_id: "srv".to_string(),
            tool_name: "tool".to_string(),
            operation: Operation::Delegate,
        },
        Attenuation::AddConstraint {
            server_id: "srv".to_string(),
            tool_name: "tool".to_string(),
            constraint: Constraint::PathPrefix("/safe".to_string()),
        },
        Attenuation::ReduceBudget {
            server_id: "srv".to_string(),
            tool_name: "tool".to_string(),
            max_invocations: 5,
        },
        Attenuation::ShortenExpiry {
            new_expires_at: 9999,
        },
    ];

    let json = serde_json::to_string_pretty(&attenuations).unwrap();
    let restored: Vec<Attenuation> = serde_json::from_str(&json).unwrap();
    assert_eq!(attenuations, restored);
}

// ----- `delegate` mint helper -----------------------------------

fn delegate_parent_token(
    parent_kp: &Arc<Keypair>,
    subject_kp: &Keypair,
    scope: ChioScope,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: "cap-parent".to_string(),
        issuer: parent_kp.public_key().id(),
        subject: subject_kp.public_key().id(),
        scope,
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &capability_signer(parent_kp)).unwrap()
}

// Authenticate deliberately inconsistent inputs without relying on the
// issuance API, which refuses to mint them.
fn resign_and_verify_capability_body(
    issuer: &Arc<Keypair>,
    token: &mut CapabilityToken,
) -> Result<()> {
    use crate::crypto::{sign_wrapped_for_identity, verify_wrapped};

    let pin = issuer.public_key();
    let body = token.signing_body();
    let (outcome, _) = sign_wrapped_for_identity(
        &capability_signer(issuer),
        &pin,
        CHIO_CAPABILITY_SCHEMA,
        &body,
    )?;
    token.signature = outcome.signature;
    verify_wrapped(&pin, CHIO_CAPABILITY_SCHEMA, &body, &token.signature)
}

#[test]
fn signed_header_checks_follow_signature_verification() -> Result<()> {
    let (issuer, original) = bac573_capability_token(100, 200);
    let pin = issuer.public_key();
    assert!(original.verify_signature_at(&pin, 150)?);
    for (id, issued_at, expires_at, expected) in [
        ("", 100, 200, "capability id must not be empty"),
        (
            original.id.as_str(),
            160,
            160,
            "capability issuance must precede expiry",
        ),
        (
            original.id.as_str(),
            160,
            155,
            "capability issuance must precede expiry",
        ),
    ] {
        let mut token = original.clone();
        token.id = id.to_string();
        token.issued_at = issued_at;
        token.expires_at = expires_at;
        assert!(!token.verify_signature(&pin)?);
        assert!(!token.verify_signature_at(&pin, 150)?);

        resign_and_verify_capability_body(&issuer, &mut token)?;
        assert!(matches!(
            token.validate_ordinary_delegation(),
            Err(Error::AttenuationViolation { reason }) if reason == expected
        ));
        for result in [
            token.verify_signature(&pin),
            token.verify_signature_at(&pin, 150),
        ] {
            assert!(
                matches!(result, Err(Error::AttenuationViolation { reason }) if reason == expected)
            );
        }
    }
    Ok(())
}

#[test]
fn ordinary_scope_requires_the_independent_pin_for_direct_and_plain_linked_tokens() -> Result<()> {
    let issuer = Arc::new(Keypair::generate());
    let subject = Keypair::generate();
    let authorized = plain_delegation_scope();
    let pin = scope_hash(&authorized)?;
    let other = scope_hash(&ChioScope::default())?;
    let direct = delegate_parent_token(&issuer, &subject, authorized.clone(), 100, 200);
    let linked = sign_plain_delegation(&issuer, &subject.public_key(), authorized)?;
    assert!(matches!(
        direct.validate_hop_declarations(&direct),
        Err(Error::DelegationChainBroken { reason }) if reason == "a signed transition requires a delegation link"
    ));
    for token in [direct, linked] {
        assert!(token.verify_signature(&issuer.public_key())?);
        token.validate_ordinary_scope(&pin)?;
        assert!(matches!(
            token.validate_ordinary_scope(&other),
            Err(Error::AttenuationViolation { reason }) if reason.contains("pinned issuer scope")
        ));
    }
    Ok(())
}

#[test]
fn signed_hop_checks_both_expiry_declarations_against_parent_and_child() -> Result<()> {
    let issuer = Arc::new(Keypair::generate());
    let delegator = Arc::new(Keypair::generate());
    let subject = Keypair::generate().public_key().id();
    let authorized = plain_delegation_scope();
    let pin = scope_hash(&authorized)?;
    let parent = delegate_parent_token(&issuer, &delegator, authorized, 100, 200);
    assert!(parent.verify_signature(&issuer.public_key())?);
    parent.validate_ordinary_scope(&pin)?;
    let scope = make_scope(vec![make_grant("srv", "tool", vec![Operation::Invoke])]);
    let proof = AttenuationProof {
        parent_scope_hash: pin.clone(),
        child_scope_hash: scope_hash(&scope)?,
        normalized_subset_proof: compute_attenuation_witness(&parent.scope, &scope)?,
    };
    let steps = |new_expires_at| vec![Attenuation::ShortenExpiry { new_expires_at }];
    let link = |bound| {
        DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent.id.clone(),
                delegator: parent.subject,
                delegatee: subject,
                attenuations: steps(bound),
                timestamp: 120,
                scope_hash: pin.clone(),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &subject_signer(&delegator),
        )
    };
    let child = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "cap-child".to_string(),
                issuer: parent.issuer,
                subject,
                scope,
                issued_at: 120,
                expires_at: 180,
                delegation_chain: vec![link(180)?],
                aggregate_invocation_budget: None,
            },
            caveats: vec![],
            scope_attenuations: steps(200),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        delegator_keys(&[delegator.public_key()]),
        &capability_signer(&issuer),
    )?;
    assert!(child.verify_signature(&issuer.public_key())?);
    child.validate_ordinary_scope(&pin)?;
    assert!(matches!(
        child.validate_ordinary_scope(&scope_hash(&child.scope)?),
        Err(Error::DelegationChainBroken { reason }) if reason.contains("scope_hash does not match trust root")
    ));
    child.validate_hop_declarations(&parent)?;

    // One party's valid declaration cannot excuse the other party's
    // bound below the signed child expiry or above the parent expiry.
    for (bound, expected) in [
        (179, "declared ShortenExpiry step"),
        (201, "attenuation step extends expiry"),
    ] {
        for (link_bound, leaf_bound) in [(bound, 180), (200, bound)] {
            let mut candidate = child.clone();
            let signed_link = link(link_bound)?;
            assert!(signed_link.verify_signature(&delegator.public_key())?);
            candidate.delegation_chain = vec![signed_link];
            candidate.scope_attenuations = Some(steps(leaf_bound));
            resign_and_verify_capability_body(&issuer, &mut candidate)?;
            assert!(candidate.verify_signature(&issuer.public_key())?);
            assert!(matches!(
                candidate.validate_hop_declarations(&parent),
                Err(Error::AttenuationViolation { reason }) if reason.contains(expected)
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_mints_signed_link_for_subset_scope() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope.clone(), 1000, 2000);
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    let receipt = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [7_u8; 16],
    )
    .unwrap();

    assert!(receipt
        .link
        .verify_signature(&subject.public_key())
        .unwrap());
    assert_eq!(receipt.link.scope_hash, scope_hash(&parent_scope).unwrap());
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_widening_scope() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    // Child tries to add a non-parent operation, widening the parent.
    let widened = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::ReadResult],
    )]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &widened,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_parent_without_delegate_operation() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope.clone(), 1000, 2000);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &parent_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_extending_expiry() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    let attenuation = crate::delegation_receipt::ScopeAttenuation {
        steps: vec![],
        child_expires_at: Some(3000), // > parent.expires_at
        budget_share_bps: None,
    };
    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));

    // sanity: at-or-below parent expiry is accepted.
    let ok = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation {
            steps: vec![],
            child_expires_at: Some(1800),
            budget_share_bps: None,
        },
        1500,
        [0_u8; 16],
    );
    assert!(ok.is_ok());
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_wrong_delegator_key() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let imposter = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&imposter), // not parent.subject
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_tampered_parent_signature() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let mut parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    parent.id = "cap-parent-tampered".to_string();

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        1500,
        [0_u8; 16],
    )
    .unwrap_err();

    assert!(matches!(err, Error::SignatureVerificationFailed));
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_parent_before_issued_at() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        999,
        [0_u8; 16],
    )
    .unwrap_err();

    assert!(matches!(
        err,
        Error::CapabilityNotYetValid { not_before: 1000 }
    ));
}

#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_signed_at_at_or_after_parent_expiry() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        ScopeAttenuation::empty(),
        2000, // == parent.expires_at
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

// ---------------------------------------------------------------------------
// Time-checked verify entry points fold the validity window into the
// signature-verification path so "signature-valid" cannot diverge from
// "unexpired". Each checked entry point is fail-closed and signature-first.
// ---------------------------------------------------------------------------

fn bac573_capability_token(issued_at: u64, expires_at: u64) -> (Arc<Keypair>, CapabilityToken) {
    let kp = Arc::new(Keypair::generate());
    let body = CapabilityTokenBody {
        id: "bac573-cap".to_string(),
        issuer: kp.public_key().id(),
        subject: Keypair::generate().public_key().id(),
        scope: make_scope(vec![make_grant(
            "srv-a",
            "file_read",
            vec![Operation::Invoke],
        )]),
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, &capability_signer(&kp)).unwrap();
    (kp, token)
}

#[test]
fn bac573_capability_token_verify_at_within_window_passes() {
    let (kp, token) = bac573_capability_token(1000, 2000);
    assert!(token.verify_signature_at(&kp.public_key(), 1500).unwrap());
    // Boundaries: issued_at is inclusive, expires_at is exclusive.
    assert!(token.verify_signature_at(&kp.public_key(), 1000).unwrap());
}

#[test]
fn bac573_capability_token_verify_at_expired_is_rejected() {
    let (kp, token) = bac573_capability_token(1000, 2000);
    // now == expires_at and now > expires_at both reject (fail-closed).
    assert!(matches!(
        token.verify_signature_at(&kp.public_key(), 2000),
        Err(Error::CapabilityExpired { expires_at: 2000 })
    ));
    assert!(matches!(
        token.verify_signature_at(&kp.public_key(), 9999),
        Err(Error::CapabilityExpired { expires_at: 2000 })
    ));
}

#[test]
fn bac573_capability_token_verify_at_not_yet_valid_is_rejected() {
    let (kp, token) = bac573_capability_token(1000, 2000);
    assert!(matches!(
        token.verify_signature_at(&kp.public_key(), 999),
        Err(Error::CapabilityNotYetValid { not_before: 1000 })
    ));
}

#[test]
fn bac573_capability_token_verify_at_bad_signature_fails_before_time_check() {
    // An expired token whose signature is ALSO invalid must report the
    // signature failure (Ok(false)), not the time error: signature is checked
    // first, so the time window cannot leak through a forged token.
    let (kp, mut token) = bac573_capability_token(1000, 2000);
    token.subject = Keypair::generate().public_key().id(); // breaks the signature
    assert!(!token.verify_signature_at(&kp.public_key(), 9999).unwrap());
    // And in-window with a broken signature is still a plain rejection.
    assert!(!token.verify_signature_at(&kp.public_key(), 1500).unwrap());
}

fn bac573_approval_token(issued_at: u64, expires_at: u64) -> (Keypair, GovernedApprovalToken) {
    let approver = Keypair::generate();
    let body = GovernedApprovalTokenBody {
        id: "bac573-approval".to_string(),
        approver: approver.public_key(),
        subject: Keypair::generate().public_key(),
        governed_intent_hash: "intent-hash".to_string(),
        request_id: "req-1".to_string(),
        threshold_proposal_hash: None,
        issued_at,
        expires_at,
        decision: GovernedApprovalDecision::Approved,
    };
    let token = GovernedApprovalToken::sign(body, &approver).unwrap();
    (approver, token)
}

#[test]
fn bac573_approval_token_verify_at_window_enforced() {
    let (_approver, token) = bac573_approval_token(1000, 2000);
    assert!(token.verify_integrity_embedded_key_at(1500).unwrap());
    assert!(matches!(
        token.verify_integrity_embedded_key_at(2000),
        Err(Error::CapabilityExpired { expires_at: 2000 })
    ));
    assert!(matches!(
        token.verify_integrity_embedded_key_at(999),
        Err(Error::CapabilityNotYetValid { not_before: 1000 })
    ));
}

#[test]
fn bac573_approval_token_verify_at_bad_signature_fails_first() {
    let (_approver, mut token) = bac573_approval_token(1000, 2000);
    // Break the signature; expired and forged -> signature failure first.
    token.subject = Keypair::generate().public_key();
    assert!(!token.verify_integrity_embedded_key_at(9999).unwrap());
}

fn bac573_upstream_proof(
    issued_at: u64,
    expires_at: u64,
) -> (Keypair, GovernedUpstreamCallChainProof) {
    let signer = Keypair::generate();
    let proof = GovernedUpstreamCallChainProof::sign(
        GovernedUpstreamCallChainProofBody {
            signer: signer.public_key(),
            subject: Keypair::generate().public_key(),
            chain_id: "chain-1".to_string(),
            parent_request_id: "req-parent-1".to_string(),
            parent_receipt_id: Some("rc-parent-1".to_string()),
            origin_subject: "origin-subject".to_string(),
            delegator_subject: "delegator-subject".to_string(),
            issued_at,
            expires_at,
        },
        &signer,
    )
    .unwrap();
    (signer, proof)
}

#[test]
fn bac573_upstream_proof_verify_at_window_enforced() {
    let (_signer, proof) = bac573_upstream_proof(1000, 2000);
    assert!(proof.verify_integrity_embedded_key_at(1500).unwrap());
    assert!(matches!(
        proof.verify_integrity_embedded_key_at(2000),
        Err(Error::CapabilityExpired { expires_at: 2000 })
    ));
    assert!(matches!(
        proof.verify_integrity_embedded_key_at(999),
        Err(Error::CapabilityNotYetValid { not_before: 1000 })
    ));
}

#[test]
fn bac573_upstream_proof_verify_at_bad_signature_fails_first() {
    let (_signer, mut proof) = bac573_upstream_proof(1000, 2000);
    proof.subject = Keypair::generate().public_key(); // breaks the signature
    assert!(!proof.verify_integrity_embedded_key_at(9999).unwrap());
}

fn bac573_continuation_token(
    issued_at: u64,
    expires_at: u64,
) -> (Keypair, CallChainContinuationToken) {
    let signer = Keypair::generate();
    let subject = Keypair::generate();
    let token = CallChainContinuationToken::sign(
        CallChainContinuationTokenBody {
            schema: CHIO_CALL_CHAIN_CONTINUATION_SCHEMA.to_string(),
            token_id: "continuation-1".to_string(),
            signer: signer.public_key(),
            subject: subject.public_key(),
            chain_id: "chain-1".to_string(),
            parent_request_id: "req-parent-1".to_string(),
            parent_receipt_id: Some("rc-parent-1".to_string()),
            parent_receipt_hash: Some("receipt-hash-1".to_string()),
            parent_session_anchor: None,
            current_subject: subject.public_key().to_text(),
            delegator_subject: "delegator-subject".to_string(),
            origin_subject: "origin-subject".to_string(),
            parent_capability_id: Some("cap-parent-1".to_string()),
            delegation_link_hash: Some("delegation-link-hash-1".to_string()),
            governed_intent_hash: Some("intent-hash-1".to_string()),
            audience: None,
            nonce: Some("nonce-1".to_string()),
            issued_at,
            expires_at,
        },
        &signer,
    )
    .unwrap();
    (signer, token)
}

#[test]
fn bac573_continuation_token_verify_at_window_enforced() {
    let (_signer, token) = bac573_continuation_token(1000, 2000);
    assert!(token.verify_integrity_embedded_key_at(1500).unwrap());
    assert!(matches!(
        token.verify_integrity_embedded_key_at(2000),
        Err(Error::CapabilityExpired { expires_at: 2000 })
    ));
    assert!(matches!(
        token.verify_integrity_embedded_key_at(999),
        Err(Error::CapabilityNotYetValid { not_before: 1000 })
    ));
}

#[test]
fn bac573_continuation_token_verify_at_bad_signature_fails_first() {
    let (_signer, mut token) = bac573_continuation_token(1000, 2000);
    token.subject = Keypair::generate().public_key(); // breaks the signature
    assert!(!token.verify_integrity_embedded_key_at(9999).unwrap());
}

// ---------------------------------------------------------------------------
// Attenuation-step narrowing + parent-relative budget_share_bps.
// ---------------------------------------------------------------------------

#[cfg(feature = "delegation")]
fn capped_grant(
    server: &str,
    tool: &str,
    ops: Vec<Operation>,
    max_invocations: Option<u32>,
    max_total_cost: Option<MonetaryAmount>,
) -> ToolGrant {
    ToolGrant {
        server_id: server.to_string(),
        tool_name: tool.to_string(),
        operations: ops,
        constraints: vec![],
        max_invocations,
        max_cost_per_invocation: None,
        max_total_cost,
        dpop_required: None,
    }
}

/// A valid narrowing step (reduce max_invocations below the parent cap) is
/// accepted and rides onto the signed link.
#[cfg(feature = "delegation")]
#[test]
fn delegate_accepts_valid_narrowing_step() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
        Some(10),
        None,
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child scope narrows max_invocations 10 -> 4; the step mirrors that.
    let child_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke],
        Some(4),
        None,
    )]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::ReduceBudget {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        max_invocations: 4,
    }]);

    let receipt = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [9_u8; 16],
    )
    .unwrap();
    assert!(receipt
        .link
        .verify_signature(&subject.public_key())
        .unwrap());
    assert_eq!(receipt.link.attenuations.len(), 1);
}

/// A widening step (raise max_invocations above the parent cap) is rejected
/// fail-closed even though the child *scope* itself is a subset.
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_widening_step() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
        Some(10),
        None,
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child scope is a valid subset (max 5 <= 10), so subset validation passes,
    // but the step claims a budget of 50 invocations -- a widening.
    let child_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke],
        Some(5),
        None,
    )]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::ReduceBudget {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        max_invocations: 50, // > parent cap 10
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

/// A step targeting a tool the parent never held is a widening and rejected.
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_step_for_unknown_tool() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::AddConstraint {
        server_id: "srv-a".to_string(),
        tool_name: "tool-NOT-IN-PARENT".to_string(),
        constraint: Constraint::MaxLength(8),
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

/// A monetary cost step in a different currency than the parent's cap is
/// rejected (same currency required for a meaningful narrowing comparison).
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_cost_step_currency_switch() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
        None,
        Some(MonetaryAmount {
            units: 1_000,
            currency: "USD".to_string(),
        }),
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let child_scope = make_scope(vec![capped_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke],
        None,
        Some(MonetaryAmount {
            units: 500,
            currency: "USD".to_string(),
        }),
    )]);

    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::ReduceTotalCost {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        // Lower number but different currency: not a valid narrowing.
        max_total_cost: MonetaryAmount {
            units: 1,
            currency: "EUR".to_string(),
        },
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

/// A child budget_share_bps within the parent's share is accepted; one that
/// exceeds the parent's share is rejected parent-relative.
#[cfg(feature = "delegation")]
#[test]
fn delegate_enforces_parent_relative_budget_share() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    // Parent only holds 30% of the budget; re-sign as an attenuated token so the
    // budget_share_bps is covered by the signature and verify_signature() passes.
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let plain = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let attenuated_parent = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: plain.body(),
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: AttenuationProof {
                parent_scope_hash: scope_hash(&plain.scope).unwrap(),
                child_scope_hash: scope_hash(&plain.scope).unwrap(),
                normalized_subset_proof: compute_attenuation_witness(&plain.scope, &plain.scope)
                    .unwrap(),
            },
            budget_share_bps: Some(3_000),
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    assert!(attenuated_parent
        .verify_signature(&issuer.public_key())
        .unwrap());
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    // A child claiming 50% exceeds the parent's 30% -> reject.
    let over = ScopeAttenuation {
        steps: vec![],
        child_expires_at: None,
        budget_share_bps: Some(5_000),
    };
    let err = delegate(
        DelegationParent {
            token: &attenuated_parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        over,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));

    // A child claiming 20% is within the parent's 30% -> accept.
    let within = ScopeAttenuation {
        steps: vec![],
        child_expires_at: None,
        budget_share_bps: Some(2_000),
    };
    let ok = delegate(
        DelegationParent {
            token: &attenuated_parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        within,
        1500,
        [1_u8; 16],
    );
    assert!(ok.is_ok());
}

/// When the parent is budget-attenuated (holds a reduced `budget_share_bps`), a
/// child that omits its own `budget_share_bps` is rejected fail-closed:
/// downstream admission treats a missing child share as the full 100% ceiling,
/// so omission would silently widen the parent's reduced share. A child that
/// states an explicit share `<=` the parent's is accepted.
#[cfg(feature = "delegation")]
#[test]
fn delegate_requires_child_share_under_attenuated_parent() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    // Parent only holds 30% of the budget; re-sign as an attenuated token so the
    // budget_share_bps is covered by the signature and verify_signature() passes.
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let plain = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let attenuated_parent = CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: plain.body(),
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: AttenuationProof {
                parent_scope_hash: scope_hash(&plain.scope).unwrap(),
                child_scope_hash: scope_hash(&plain.scope).unwrap(),
                normalized_subset_proof: compute_attenuation_witness(&plain.scope, &plain.scope)
                    .unwrap(),
            },
            budget_share_bps: Some(3_000),
        },
        &capability_signer(&issuer),
    )
    .unwrap();
    assert!(attenuated_parent
        .verify_signature(&issuer.public_key())
        .unwrap());
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    // Child OMITS budget_share_bps while the parent holds a reduced 30% share ->
    // reject: an absent child share would widen to the full budget downstream.
    let omitted = ScopeAttenuation {
        steps: vec![],
        child_expires_at: None,
        budget_share_bps: None,
    };
    let err = delegate(
        DelegationParent {
            token: &attenuated_parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        omitted,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));

    // Child states an explicit share within the parent's 30% -> accept.
    let within = ScopeAttenuation {
        steps: vec![],
        child_expires_at: None,
        budget_share_bps: Some(2_500),
    };
    let ok = delegate(
        DelegationParent {
            token: &attenuated_parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        within,
        1500,
        [2_u8; 16],
    );
    assert!(ok.is_ok());
}

/// A wildcard parent grant (`*:*`) covers a concrete child step. Step
/// validation honors wildcard parent grants the same way scope subset
/// validation does, so a legitimate concrete-child step is accepted rather
/// than falsely rejected as targeting a tool outside the parent scope.
#[cfg(feature = "delegation")]
#[test]
fn delegate_honors_wildcard_parent_grant_in_step_validation() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    // Parent grants every server and tool via `*:*` and authorizes delegation.
    let parent_scope = make_scope(vec![make_grant(
        "*",
        "*",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child narrows to a single concrete tool; the step targets that concrete
    // tool, which the `*:*` parent grant covers. The declared AddConstraint step
    // must also be reflected in the child grant, so the child carries the
    // MaxLength(8) constraint the step adds.
    let child_scope = make_scope(vec![ToolGrant {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![Constraint::MaxLength(8)],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::AddConstraint {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        constraint: Constraint::MaxLength(8),
    }]);

    let receipt = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [3_u8; 16],
    )
    .unwrap();
    assert!(receipt
        .link
        .verify_signature(&subject.public_key())
        .unwrap());
    assert_eq!(receipt.link.attenuations.len(), 1);
}

/// Re-sign a plain token as an attenuated token carrying an explicit
/// `budget_share_bps`, so the share is covered by the signature.
#[cfg(feature = "delegation")]
fn attenuated_share_parent(
    issuer: &Arc<Keypair>,
    plain: &CapabilityToken,
    budget_share_bps: u16,
) -> CapabilityToken {
    CapabilityToken::sign_attenuated(
        CapabilityTokenAttenuationBody {
            body: plain.body(),
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: AttenuationProof {
                parent_scope_hash: scope_hash(&plain.scope).unwrap(),
                child_scope_hash: scope_hash(&plain.scope).unwrap(),
                normalized_subset_proof: compute_attenuation_witness(&plain.scope, &plain.scope)
                    .unwrap(),
            },
            budget_share_bps: Some(budget_share_bps),
        },
        &capability_signer(issuer),
    )
    .unwrap()
}

/// A parent that explicitly carries the FULL share (`Some(10_000)`) is not
/// actually budget-attenuated: omitting the child share is a no-op (downstream
/// admission treats a missing share as the same full ceiling). Such a
/// delegation must be ACCEPTED rather than rejected as if the parent held a
/// reduced share.
#[cfg(feature = "delegation")]
#[test]
fn delegate_allows_omitted_share_for_full_share_parent() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let plain = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);
    let full_share_parent = attenuated_share_parent(&issuer, &plain, 10_000);
    assert!(full_share_parent
        .verify_signature(&issuer.public_key())
        .unwrap());
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    // Child OMITS budget_share_bps; the parent holds the full 100% share, so the
    // omission does not widen anything -> accept.
    let omitted = ScopeAttenuation {
        steps: vec![],
        child_expires_at: None,
        budget_share_bps: None,
    };
    let ok = delegate(
        DelegationParent {
            token: &full_share_parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        omitted,
        1500,
        [7_u8; 16],
    );
    assert!(ok.is_ok());
}

/// Overlapping parent grants must be order-independent: a broad `*:*` grant that
/// lacks the targeted operation must not mask a later concrete grant that holds
/// it. A `RemoveOperation(ReadResult)` step is a valid narrowing because the
/// concrete `srv-a:tool-x` grant holds `ReadResult`, even though the leading
/// `*:*` grant only holds `Invoke`.
#[cfg(feature = "delegation")]
#[test]
fn delegate_searches_all_matching_grants_for_step_narrowing() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    // Parent has a broad `*:*` grant (Invoke + Delegate only) FIRST, then a
    // concrete grant that additionally holds ReadResult. The step targets
    // ReadResult, which only the second (concrete) grant satisfies.
    let parent_scope = make_scope(vec![
        make_grant("*", "*", vec![Operation::Invoke, Operation::Delegate]),
        make_grant(
            "srv-a",
            "tool-x",
            vec![
                Operation::Invoke,
                Operation::Delegate,
                Operation::ReadResult,
            ],
        ),
    ]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child drops ReadResult (keeps Invoke); the declared RemoveOperation step is
    // reflected because no covering child grant still holds ReadResult.
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::RemoveOperation {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        operation: Operation::ReadResult,
    }]);

    let receipt = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [8_u8; 16],
    )
    .unwrap();
    assert!(receipt
        .link
        .verify_signature(&subject.public_key())
        .unwrap());
    assert_eq!(receipt.link.attenuations.len(), 1);
}

/// A declared step that is reduce-only against the parent but NOT reflected in
/// the child scope is rejected at mint time, so the helper never emits a receipt
/// that chio-kernel's declared-attenuation validation would later reject. Here
/// the step declares an added constraint the child grant does not carry.
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_step_not_reflected_in_child() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "srv-a",
        "tool-x",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child has NO constraint, but the step declares AddConstraint -> the
    // declared attenuation is not reflected in the child -> reject.
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::AddConstraint {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        constraint: Constraint::MaxLength(8),
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [0_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

/// Attenuation correctness: a wildcard step TARGET must cover concrete child grants when checking that a declared
/// removal is reflected in the child.
///
/// A `*:*` parent delegates a concrete `srv-a:tool-x` child while declaring
/// `RemoveOperation { server_id: "*", tool_name: "*", operation: Invoke }`. The
/// parent-side step check accepts this (the `*:*` parent grant holds Invoke),
/// but the child still grants Invoke on the concrete tool, so the declared
/// removal is NOT truly reflected. The child-side matcher lets the wildcard
/// step target cover the concrete child grant, so the link is rejected
/// fail-closed.
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_wildcard_remove_operation_step_not_reflected_in_concrete_child() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    // Parent grants every server and tool via `*:*` and authorizes delegation.
    let parent_scope = make_scope(vec![make_grant(
        "*",
        "*",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child is concrete and STILL holds Invoke on srv-a:tool-x.
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);

    // The step declares a wildcard removal of Invoke, but the concrete child
    // grant still holds Invoke -> the declared removal is not reflected.
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::RemoveOperation {
        server_id: "*".to_string(),
        tool_name: "*".to_string(),
        operation: Operation::Invoke,
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [9_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

/// Companion to the case above: a wildcard step TARGET that IS truly
/// reflected in the concrete child must be accepted. Here the parent `*:*` grant
/// holds `ReadResult`, the step declares its wildcard removal, and the concrete
/// child drops `ReadResult` (keeps Invoke), so the removal is genuinely
/// reflected. This proves the child-side matcher does not over-reject valid
/// wildcard-removal narrowings.
#[cfg(feature = "delegation")]
#[test]
fn delegate_accepts_wildcard_remove_operation_step_reflected_in_concrete_child() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "*",
        "*",
        vec![
            Operation::Invoke,
            Operation::Delegate,
            Operation::ReadResult,
        ],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Concrete child keeps Invoke but drops ReadResult, so the wildcard removal
    // of ReadResult is genuinely reflected.
    let child_scope = make_scope(vec![make_grant("srv-a", "tool-x", vec![Operation::Invoke])]);
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::RemoveOperation {
        server_id: "*".to_string(),
        tool_name: "*".to_string(),
        operation: Operation::ReadResult,
    }]);

    let receipt = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [10_u8; 16],
    )
    .unwrap();
    assert!(receipt
        .link
        .verify_signature(&subject.public_key())
        .unwrap());
    assert_eq!(receipt.link.attenuations.len(), 1);
}

/// Attenuation correctness: the mirror of the wildcard-step case. A
/// CONCRETE step TARGET must cover a WILDCARD child grant
/// when checking that a declared removal is reflected in the child.
///
/// A `*:*` parent delegates a wildcard `*:*` child while declaring
/// `RemoveOperation { server_id: "srv-a", tool_name: "tool-x", operation: Invoke }`.
/// The parent-side step check accepts this (the `*:*` parent grant holds
/// Invoke), but the wildcard child grant STILL holds Invoke on srv-a:tool-x
/// through its asterisk, so the declared removal is NOT truly reflected. Before
/// the bidirectional matcher the reflection check matched only when the STEP
/// target was wildcard, so the concrete step never matched the wildcard child
/// grant and the under-declared link was signed; chio-kernel's
/// declared-attenuation check would then reject the minted token (mint and
/// kernel disagree). With the bidirectional matcher the concrete step target
/// covers the wildcard child grant and the link is rejected fail-closed.
#[cfg(feature = "delegation")]
#[test]
fn delegate_rejects_concrete_remove_operation_step_not_reflected_in_wildcard_child() {
    use crate::delegation_receipt::ScopeAttenuation;

    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();

    let parent_scope = make_scope(vec![make_grant(
        "*",
        "*",
        vec![Operation::Invoke, Operation::Delegate],
    )]);
    let trusted_scope_hash = scope_hash(&parent_scope).unwrap();
    let parent = delegate_parent_token(&issuer, &subject, parent_scope, 1000, 2000);

    // Child is wildcard and STILL holds Invoke on srv-a:tool-x via its asterisk.
    let child_scope = make_scope(vec![make_grant(
        "*",
        "*",
        vec![Operation::Invoke, Operation::Delegate],
    )]);

    // The step declares a concrete removal of Invoke, but the wildcard child
    // grant still holds Invoke on the targeted tool -> not reflected.
    let attenuation = ScopeAttenuation::from_steps(vec![Attenuation::RemoveOperation {
        server_id: "srv-a".to_string(),
        tool_name: "tool-x".to_string(),
        operation: Operation::Invoke,
    }]);

    let err = delegate(
        DelegationParent {
            token: &parent,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &trusted_scope_hash,
        },
        &child_scope,
        &subject_signer(&subject),
        &delegatee.public_key(),
        attenuation,
        1500,
        [11_u8; 16],
    )
    .unwrap_err();
    assert!(matches!(err, Error::AttenuationViolation { .. }));
}

mod authority_readers;

#[test]
fn capability_token_pinned_verify_refuses_another_issuer_key() {
    let (kp, token) = bac573_capability_token(1000, 2000);
    let other = Keypair::from_seed(&[0x5a; 32]).public_key();

    assert!(matches!(
        token.verify_signature(&other),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        token.verify_signature_at(&other, 1500),
        Err(Error::SignerKeyMismatch)
    ));

    let issuer = kp.public_key();
    assert!(token.verify_signature(&issuer).unwrap());
    assert!(token.verify_signature_at(&issuer, 1500).unwrap());
}
