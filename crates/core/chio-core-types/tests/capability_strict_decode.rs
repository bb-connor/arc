//! Every signed type in the capability tree refuses a member it would not
//! sign, so a padded token cannot decode and still verify.

use chio_core_types::capability::attenuation::{
    compute_attenuation_witness, scope_hash, validate_delegation_chain_with_trust_root,
    Attenuation, AttenuationProof, DelegationLink, DelegationLinkBody,
};
use chio_core_types::capability::scope::{
    ChioScope, Constraint, ModelSafetyTier, Operation, PromptGrant, ResourceGrant, ToolGrant,
};
use chio_core_types::capability::token::{
    CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody,
};
use chio_core_types::crypto::{AuthorityRole, KeySet, Keypair, RoleSigner};
use chio_security_types::strict_serde::DUPLICATE_KEY;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const DELEGATOR_SEED: [u8; 32] = [7; 32];

fn delegable_parent(scope: &ChioScope) -> ChioScope {
    let mut parent = scope.clone();
    for grant in &mut parent.grants {
        grant.operations.push(Operation::Delegate);
    }
    for grant in &mut parent.resource_grants {
        grant.operations.push(Operation::Delegate);
    }
    for grant in &mut parent.prompt_grants {
        grant.operations.push(Operation::Delegate);
    }
    parent
}

fn delegated_token(
    id: &str,
    issuer_seed: u8,
    delegatee_seed: u8,
    parent: &ChioScope,
    scope: ChioScope,
    attenuation: Attenuation,
) -> TestResult<CapabilityToken> {
    let issuer = Keypair::from_seed(&[issuer_seed; 32]);
    let delegator = Keypair::from_seed(&DELEGATOR_SEED);
    let delegatee = Keypair::from_seed(&[delegatee_seed; 32]).public_key().id();
    let subject_key = delegator.public_key();
    let parent_hash = scope_hash(parent)?;
    let proof = AttenuationProof {
        parent_scope_hash: parent_hash.clone(),
        child_scope_hash: scope_hash(&scope)?,
        normalized_subset_proof: compute_attenuation_witness(parent, &scope)?,
    };
    assert_ne!(proof.parent_scope_hash, proof.child_scope_hash);
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: "cap-parent".to_string(),
            delegator: subject_key.id(),
            delegatee,
            attenuations: vec![attenuation.clone()],
            timestamp: 1_710_000_000,
            scope_hash: parent_hash.clone(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(delegator)),
    )?;
    let body = CapabilityTokenBody {
        id: id.to_string(),
        issuer: issuer.public_key().id(),
        subject: delegatee,
        scope,
        issued_at: 1_710_000_000,
        expires_at: 1_710_003_600,
        delegation_chain: vec![link],
        aggregate_invocation_budget: None,
    };
    let pinned = issuer.public_key();
    let token = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![attenuation],
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        KeySet::from_untrusted_keys([subject_key])?,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
    )?;
    assert!(token.verify_signature(&pinned)?);
    validate_delegation_chain_with_trust_root(
        &token.delegation_chain,
        Some(1),
        &parent_hash,
        &pinned.id(),
        token.keys.as_ref(),
    )?;
    assert!(token.requires_chain_binding());
    token.validate_chain_binding(&parent_hash)?;
    let link = token.delegation_chain.first().ok_or("signed link")?;
    assert_eq!(
        token.scope_attenuations.as_deref(),
        Some(link.attenuations.as_slice())
    );
    Ok(token)
}

fn signed_token() -> TestResult<Value> {
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv".to_string(),
            tool_name: "read".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![
                Constraint::PathPrefix("/workspace".to_string()),
                Constraint::GovernedIntentRequired,
                Constraint::ModelConstraint {
                    allowed_model_ids: vec!["model-a".to_string()],
                    min_safety_tier: Some(ModelSafetyTier::Standard),
                },
            ],
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![ResourceGrant {
            uri_pattern: "file:///workspace/*".to_string(),
            operations: vec![Operation::Read],
        }],
        prompt_grants: vec![PromptGrant {
            prompt_name: "summarize".to_string(),
            operations: vec![Operation::Get],
        }],
    };
    let mut parent = delegable_parent(&scope);
    let mut other = parent.grants.first().ok_or("read grant")?.clone();
    other.tool_name = "other".to_string();
    parent.grants.push(other);
    let step = Attenuation::RemoveTool {
        server_id: "srv".to_string(),
        tool_name: "other".to_string(),
    };
    Ok(serde_json::to_value(delegated_token(
        "cap-strict",
        3,
        4,
        &parent,
        scope,
        step,
    )?)?)
}

fn refusal(value: Value) -> Option<String> {
    serde_json::from_value::<CapabilityToken>(value)
        .err()
        .map(|error| error.to_string())
}

#[test]
fn the_signed_token_decodes_and_verifies() -> TestResult {
    let wire = signed_token()?;
    let token: CapabilityToken = serde_json::from_value(wire.clone())?;
    assert!(token.verify_signature(&Keypair::from_seed(&[3; 32]).public_key())?);
    let link = token.delegation_chain.first().ok_or("delegation link")?;
    let delegator = Keypair::from_seed(&DELEGATOR_SEED).public_key();
    assert!(link.verify_signature(&delegator)?);

    // The previous positive fixture omitted both fields and reused the issuer
    // as the delegator. Each of those shapes must now fail at decode time.
    let mut no_table = wire.clone();
    no_table
        .as_object_mut()
        .ok_or("token object")?
        .remove("keys")
        .ok_or("keys")?;
    assert!(refusal(no_table).is_some_and(|e| e.contains("delegation chain requires keys")));
    let mut no_hash = wire.clone();
    no_hash["delegation_chain"][0]
        .as_object_mut()
        .ok_or("link object")?
        .remove("scope_hash")
        .ok_or("scope hash")?;
    assert!(refusal(no_hash).is_some_and(|e| e.contains("missing field `scope_hash`")));
    let mut issuer_in_table = wire;
    issuer_in_table["issuer"] = serde_json::to_value(delegator.id())?;
    assert!(refusal(issuer_in_table)
        .is_some_and(|e| e.contains("issuer cannot appear in delegation keys")));
    Ok(())
}

#[test]
fn explicit_empty_steps_preserve_omission_but_cannot_erase_a_signed_step() -> TestResult {
    let issuer = Keypair::from_seed(&[3; 32]);
    let pin = issuer.public_key();
    let plain = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-plain".into(),
            issuer: pin.id(),
            subject: Keypair::from_seed(&[4; 32]).public_key().id(),
            scope: ChioScope::default(),
            issued_at: 1_710_000_000,
            expires_at: 1_710_003_600,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
    )?;
    let omitted = serde_json::to_value(plain)?;
    assert!(omitted.get("scope_attenuations").is_none());
    let mut explicit = omitted.clone();
    explicit["scope_attenuations"] = json!([]);
    let decoded: CapabilityToken = serde_json::from_value(explicit)?;
    assert!(!decoded.requires_chain_binding());
    assert!(decoded.verify_signature(&pin)?);
    assert_eq!(serde_json::to_value(decoded)?, omitted);

    let mut narrowed = signed_token()?;
    narrowed["scope_attenuations"] = json!([]);
    let changed: CapabilityToken = serde_json::from_value(narrowed)?;
    assert!(changed.requires_chain_binding());
    assert!(!changed.verify_signature(&pin)?);
    Ok(())
}

#[test]
fn every_capability_record_refuses_an_unknown_member() -> TestResult {
    let token = signed_token()?;
    for (record, path) in [
        ("CapabilityToken", ""),
        ("ChioScope", "/scope"),
        ("ToolGrant", "/scope/grants/0"),
        ("ResourceGrant", "/scope/resource_grants/0"),
        ("PromptGrant", "/scope/prompt_grants/0"),
        ("DelegationLink", "/delegation_chain/0"),
        ("Attenuation", "/delegation_chain/0/attenuations/0"),
        ("Token attenuation", "/scope_attenuations/0"),
        ("AttenuationProof", "/attenuation_proof"),
        (
            "AttenuationWitness",
            "/attenuation_proof/normalizedSubsetProof",
        ),
        (
            "GrantSubsetRelation",
            "/attenuation_proof/normalizedSubsetProof/subsetRelations/0",
        ),
    ] {
        let mut padded = token.clone();
        padded
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .ok_or(record)?
            .insert("pad".to_string(), json!(0));
        let error = refusal(padded).ok_or(record)?;
        assert!(
            error.starts_with("unknown field `pad`, expected"),
            "{record}: {error}"
        );
    }
    Ok(())
}

#[test]
fn a_unit_constraint_refuses_a_value_member() -> TestResult {
    let mut padded = signed_token()?;
    padded["scope"]["grants"][0]["constraints"][1]["value"] = Value::Null;
    assert_eq!(
        refusal(padded).as_deref(),
        Some(chio_security_types::strict_serde::DROPPED_INPUT)
    );
    Ok(())
}

#[test]
fn a_token_body_refuses_an_unknown_member() -> TestResult {
    let mut body = signed_token()?;
    let members = body.as_object_mut().ok_or("token object")?;
    for envelope_field in [
        "schema",
        "signature",
        "keys",
        "attenuation_proof",
        "scope_attenuations",
    ] {
        members.remove(envelope_field).ok_or(envelope_field)?;
    }
    serde_json::from_value::<CapabilityTokenBody>(Value::Object(members.clone()))?;
    members.insert("pad".to_string(), json!(0));
    let error = serde_json::from_value::<CapabilityTokenBody>(body)
        .err()
        .map(|error| error.to_string())
        .ok_or("padded body decoded")?;
    assert!(
        error.starts_with("unknown field `pad`, expected"),
        "{error}"
    );
    Ok(())
}

#[test]
fn a_delegation_link_body_refuses_an_unknown_member() -> TestResult {
    let mut link = signed_token()?["delegation_chain"][0].clone();
    let members = link.as_object_mut().ok_or("link object")?;
    members.remove("signature").ok_or("link signature")?;
    serde_json::from_value::<DelegationLinkBody>(Value::Object(members.clone()))?;
    members.insert("pad".to_string(), json!(0));
    let error = serde_json::from_value::<DelegationLinkBody>(link)
        .err()
        .map(|error| error.to_string())
        .ok_or("padded link body decoded")?;
    assert!(
        error.starts_with("unknown field `pad`, expected"),
        "{error}"
    );
    Ok(())
}

fn token_with_add_constraint() -> TestResult<String> {
    let mut scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv".to_string(),
            tool_name: "read".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![Constraint::PathPrefix("/workspace".to_string())],
            max_invocations: Some(1),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    };
    let constraint = Constraint::DomainExact("a.example".to_string());
    let parent = delegable_parent(&scope);
    scope
        .grants
        .first_mut()
        .ok_or("read grant")?
        .constraints
        .push(constraint.clone());
    let step = Attenuation::AddConstraint {
        server_id: "srv".to_string(),
        tool_name: "read".to_string(),
        constraint,
    };
    Ok(serde_json::to_string(&delegated_token(
        "cap-duplicate",
        5,
        6,
        &parent,
        scope,
        step,
    )?)?)
}

fn replace_once(text: &str, from: &str, to: &str) -> TestResult<String> {
    if text.matches(from).count() != 1 {
        return Err(format!("{from} must appear once").into());
    }
    Ok(text.replacen(from, to, 1))
}

#[test]
fn a_raw_token_refuses_a_repeated_constraint_key_in_a_grant_or_an_attenuation() -> TestResult {
    let token = token_with_add_constraint()?;
    let decoded: CapabilityToken = serde_json::from_str(&token)?;
    assert!(decoded.verify_signature(&Keypair::from_seed(&[5; 32]).public_key())?);
    let grant = r#"{"type":"path_prefix","value":"/workspace"}"#;
    // Each signed declaration carries the same constraint. Replace one field at
    // a time in the raw wire so both decoders see the duplicate member.
    let steps = decoded.scope_attenuations.as_deref().ok_or("token steps")?;
    let link = decoded.delegation_chain.first().ok_or("signed link")?;
    assert_eq!(steps, link.attenuations.as_slice());
    assert!(link.verify_signature(&Keypair::from_seed(&DELEGATOR_SEED).public_key())?);
    let attenuation = r#""constraint":{"type":"domain_exact","value":"a.example"}"#;
    let duplicate_step = |field: &str, replacement: &str| -> TestResult<String> {
        let original = format!(r#""{field}":{}"#, serde_json::to_string(steps)?);
        let padded = replace_once(&original, attenuation, replacement)?;
        replace_once(&token, &original, &padded)
    };
    let repeated_type =
        r#""constraint":{"type":"path_prefix","type":"domain_exact","value":"a.example"}"#;
    let repeated_value =
        r#""constraint":{"type":"domain_exact","value":"b.example","value":"a.example"}"#;
    for (padded, key) in [
        (
            replace_once(
                &token,
                grant,
                r#"{"type":"domain_exact","type":"path_prefix","value":"/workspace"}"#,
            )?,
            "type",
        ),
        (
            replace_once(
                &token,
                grant,
                r#"{"type":"path_prefix","value":"/x","value":"/workspace"}"#,
            )?,
            "value",
        ),
        (duplicate_step("attenuations", repeated_type)?, "type"),
        (duplicate_step("attenuations", repeated_value)?, "value"),
        (duplicate_step("scope_attenuations", repeated_type)?, "type"),
        (
            duplicate_step("scope_attenuations", repeated_value)?,
            "value",
        ),
    ] {
        let expected = format!("{DUPLICATE_KEY}: {key:?}");
        let direct =
            <CapabilityToken>::deserialize(&mut serde_json::Deserializer::from_str(&padded))
                .err()
                .map(|error| error.to_string());
        assert!(
            direct
                .as_deref()
                .is_some_and(|error| error.starts_with(&expected)),
            "{direct:?}"
        );
        let decoded = serde_json::from_str::<CapabilityToken>(&padded)
            .err()
            .map(|error| error.to_string());
        assert!(
            decoded
                .as_deref()
                .is_some_and(|error| error.starts_with(&expected)),
            "{decoded:?}"
        );
    }
    Ok(())
}
