//! Capability issuer authority is external. The unsigned table supplies only
//! the public bytes needed to check the signed delegation links.

use std::sync::Arc;

use chio_core_types::capability::{
    attenuation::{
        scope_hash, validate_delegation_chain, validate_delegation_chain_with_trust_root,
        DelegationLink, DelegationLinkBody,
    },
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody, CHIO_CAPABILITY_SCHEMA},
};
use chio_core_types::{
    canonical_json_bytes, sign_wrapped_for_identity, AuthorityRole, DisjointRoleKeys, Error, KeyId,
    KeySet, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signature,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn actor(seed: u8, role: AuthorityRole) -> (RoleSigner, PublicKey) {
    let keypair = Keypair::from_seed(&[seed; 32]);
    let pin = keypair.public_key();
    (RoleSigner::new(role, Arc::new(keypair)), pin)
}

fn scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "files".into(),
            tool_name: "read".into(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

fn body(
    issuer: KeyId,
    subject: KeyId,
    delegation_chain: Vec<DelegationLink>,
) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "leaf".into(),
        issuer,
        subject,
        scope: scope(),
        issued_at: 110,
        expires_at: 200,
        delegation_chain,
        aggregate_invocation_budget: None,
    }
}

fn link(
    signer: &RoleSigner,
    delegator: KeyId,
    delegatee: KeyId,
    timestamp: u64,
) -> TestResult<DelegationLink> {
    Ok(DelegationLink::sign(
        DelegationLinkBody {
            capability_id: format!("parent-{timestamp}"),
            delegator,
            delegatee,
            attenuations: vec![],
            timestamp,
            scope_hash: scope_hash(&scope())?,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        signer,
    )?)
}

struct Delegated {
    issuer: RoleSigner,
    pin: PublicKey,
    delegator: PublicKey,
    subject: PublicKey,
    token: CapabilityToken,
}

fn delegated() -> TestResult<Delegated> {
    let (issuer, pin) = actor(1, AuthorityRole::Capability);
    let (holder, delegator) = actor(2, AuthorityRole::Subject);
    let subject = Keypair::from_seed(&[3; 32]).public_key();
    let hop = link(&holder, delegator.id(), subject.id(), 100)?;
    let token = CapabilityToken::sign_with_keys(
        body(pin.id(), subject.id(), vec![hop]),
        KeySet::from_untrusted_keys([delegator.clone()])?,
        &issuer,
    )?;
    verify_issuer(&token, &pin)?;
    assert!(token.delegation_chain[0].verify_signature(&delegator)?);
    Ok(Delegated {
        issuer,
        pin,
        delegator,
        subject,
        token,
    })
}

fn verify_issuer(token: &CapabilityToken, pin: &PublicKey) -> TestResult {
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, pin.clone())])?;
    let resolved = policy
        .resolve(AuthorityRole::Capability, &token.issuer)
        .ok_or("untrusted issuer")?;
    assert!(token.verify_signature_at(&resolved, 120)?);
    policy.verify_single_role(
        AuthorityRole::Capability,
        pin,
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
        &token.signature,
    )?;
    Ok(())
}

fn refuse_wire(value: &Value) {
    assert!(matches!(
        serde_json::from_value::<CapabilityToken>(value.clone()), Err(e) if e.is_data()
    ));
}

#[test]
fn direct_capability_omits_keys_and_refuses_even_an_empty_table() -> TestResult {
    let (issuer, pin) = actor(1, AuthorityRole::Capability);
    let subject = Keypair::from_seed(&[3; 32]).public_key();
    let direct = body(pin.id(), subject.id(), vec![]);
    let token = CapabilityToken::sign(direct.clone(), &issuer)?;
    let mut wire = serde_json::to_value(&token)?;
    assert_eq!(wire["issuer"], pin.id().to_hex());
    assert_eq!(wire["subject"], subject.id().to_hex());
    assert!(wire.get("keys").is_none());
    let parsed: CapabilityToken = serde_json::from_value(wire.clone())?;
    assert!(parsed.keys.is_none());
    verify_issuer(&parsed, &pin)?;
    assert!(matches!(
        CapabilityToken::sign_with_keys(direct, KeySet::default(), &issuer),
        Err(Error::InvalidKeyId(_))
    ));
    for table in [
        Value::Null,
        json!({}),
        json!({(subject.id().to_hex()): subject.to_text()}),
    ] {
        wire["keys"] = table;
        refuse_wire(&wire);
    }
    Ok(())
}

#[test]
fn delegated_token_carries_only_delegator_bytes_outside_the_signed_body() -> TestResult {
    let f = delegated()?;
    let wire = serde_json::to_value(&f.token)?;
    assert_eq!(wire["issuer"], f.pin.id().to_hex());
    assert_eq!(wire["subject"], f.subject.id().to_hex());
    assert_eq!(
        wire["delegation_chain"][0]["delegator"],
        f.delegator.id().to_hex()
    );
    assert_eq!(
        wire["delegation_chain"][0]["delegatee"],
        f.subject.id().to_hex()
    );
    assert_eq!(
        wire["keys"],
        json!({(f.delegator.id().to_hex()): f.delegator.to_text()})
    );
    let parsed: CapabilityToken = serde_json::from_value(wire.clone())?;
    verify_issuer(&parsed, &f.pin)?;
    let mut expected = wire;
    let fields = expected.as_object_mut().ok_or("token must be an object")?;
    fields.remove("keys");
    fields.remove("signature");
    assert_eq!(
        canonical_json_bytes(&expected)?,
        canonical_json_bytes(&parsed.signing_body())?
    );
    assert!(serde_json::to_value(parsed.body())?.get("keys").is_none());
    let root_hash = scope_hash(&scope())?;
    validate_delegation_chain_with_trust_root(
        &parsed.delegation_chain,
        Some(1),
        &root_hash,
        &f.pin.id(),
        parsed.keys.as_ref(),
    )?;
    assert!(matches!(
        parsed.verify_signature(&f.delegator),
        Err(Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        parsed.delegation_chain[0].verify_signature(&f.pin),
        Err(Error::SignerKeyMismatch)
    ));
    Ok(())
}

#[test]
fn repeated_delegator_needs_one_entry_but_each_hop_needs_a_signature() -> TestResult {
    let (issuer, pin) = actor(1, AuthorityRole::Capability);
    let (a, first) = actor(2, AuthorityRole::Subject);
    let (b, second) = actor(4, AuthorityRole::Subject);
    let leaf = Keypair::from_seed(&[3; 32]).public_key();
    let chain = vec![
        link(&a, first.id(), second.id(), 100)?,
        link(&b, second.id(), first.id(), 101)?,
        link(&a, first.id(), leaf.id(), 102)?,
    ];
    let keys = KeySet::from_untrusted_keys([second.clone(), first.clone()])?;
    let token = CapabilityToken::sign_with_keys(body(pin.id(), leaf.id(), chain), keys, &issuer)?;
    let token: CapabilityToken = serde_json::from_slice(&serde_json::to_vec(&token)?)?;
    verify_issuer(&token, &pin)?;
    let table = token.keys.as_ref().ok_or("missing table")?;
    assert_eq!(table.len(), 2);
    assert_eq!(token.delegation_chain.len(), 3);
    for (hop, expected) in token.delegation_chain.iter().zip([&first, &second, &first]) {
        assert_eq!(table.get(&hop.delegator), Some(expected));
        assert!(hop.verify_signature(expected)?);
    }
    validate_delegation_chain(&token.delegation_chain, Some(3), &pin.id(), Some(table))?;
    // Structural linkage does not establish the missing per-hop attenuation witnesses.
    assert!(matches!(
        validate_delegation_chain_with_trust_root(
            &token.delegation_chain,
            Some(3),
            &scope_hash(&scope())?,
            &pin.id(),
            Some(table),
        ),
        Err(Error::DelegationChainBroken { .. })
    ));
    let partial = KeySet::from_untrusted_keys([first])?;
    let mut incomplete = serde_json::to_value(&token)?;
    incomplete["keys"] = serde_json::to_value(&partial)?;
    refuse_wire(&incomplete);
    assert!(matches!(
        CapabilityToken::sign_with_keys(token.body(), partial, &issuer),
        Err(Error::InvalidKeyId(_))
    ));
    Ok(())
}

#[test]
fn unsigned_table_is_exact_even_when_the_issuer_signature_is_valid() -> TestResult {
    let f = delegated()?;
    let policy = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, f.pin.clone())])?;
    assert!(matches!(
        CapabilityToken::sign(f.token.body(), &f.issuer),
        Err(Error::InvalidKeyId(_))
    ));
    for keys in [
        None,
        Some(KeySet::default()),
        Some(KeySet::from_untrusted_keys([f.subject.clone()])?),
        Some(KeySet::from_untrusted_keys([
            f.delegator.clone(),
            f.subject.clone(),
        ])?),
        Some(KeySet::from_untrusted_keys([
            f.delegator.clone(),
            f.pin.clone(),
        ])?),
    ] {
        let mut changed = f.token.clone();
        changed.keys = keys;
        // Table edits leave the signed preimage intact. Verification must still refuse.
        policy.verify_single_role(
            AuthorityRole::Capability,
            &f.pin,
            CHIO_CAPABILITY_SCHEMA,
            &changed.signing_body(),
            &changed.signature,
        )?;
        assert!(matches!(
            changed.validate_schema(),
            Err(Error::InvalidKeyId(_))
        ));
        assert!(matches!(
            changed.verify_signature(&f.pin),
            Err(Error::InvalidKeyId(_))
        ));
        assert!(matches!(
            validate_delegation_chain(
                &changed.delegation_chain,
                None,
                &f.pin.id(),
                changed.keys.as_ref(),
            ),
            Err(Error::InvalidKeyId(_))
        ));
        if let Some(keys) = changed.keys {
            assert!(matches!(
                CapabilityToken::sign_with_keys(f.token.body(), keys, &f.issuer),
                Err(Error::InvalidKeyId(_))
            ));
        }
    }
    // Even a set exactly matching the delegators cannot also supply the issuer.
    assert!(matches!(
        validate_delegation_chain(
            &f.token.delegation_chain,
            None,
            &f.delegator.id(),
            f.token.keys.as_ref(),
        ),
        Err(Error::InvalidKeyId(_))
    ));
    Ok(())
}

#[test]
fn delegated_wire_refuses_missing_surplus_and_misbound_keys() -> TestResult {
    let f = delegated()?;
    let mut wire = serde_json::to_value(&f.token)?;
    let id = f.delegator.id().to_hex();
    let pk = f.delegator.to_text();
    assert_ne!(id, id.to_uppercase());
    wire.as_object_mut().ok_or("token object")?.remove("keys");
    refuse_wire(&wire);
    for table in [
        Value::Null,
        json!({}),
        json!([[id, pk]]),
        json!({(id.clone()): f.subject.to_text()}),
        json!({(f.subject.id().to_hex()): pk}),
        json!({(id.to_uppercase()): pk}),
        json!({(id.clone()): &pk[..pk.len()-1]}),
        json!({(id.clone()): pk, (f.subject.id().to_hex()): f.subject.to_text()}),
        json!({(id.clone()): pk, (f.pin.id().to_hex()): f.pin.to_text()}),
    ] {
        wire["keys"] = table;
        refuse_wire(&wire);
    }
    Ok(())
}

#[test]
fn duplicate_table_and_duplicate_key_members_are_refused_on_the_wire() -> TestResult {
    let f = delegated()?;
    let raw = serde_json::to_string(&f.token)?;
    let parsed: CapabilityToken = serde_json::from_str(&raw)?;
    verify_issuer(&parsed, &f.pin)?;
    let entry = format!(r#""{}":"{}""#, f.delegator.id(), f.delegator.to_text());
    let other = format!(r#""{}":"{}""#, f.delegator.id(), f.subject.to_text());
    let table = format!(r#""keys":{{{entry}}}"#);
    for (member, duplicate) in [
        (&table, format!("{table},{table}")),
        (&entry, format!("{entry},{entry}")),
        (&entry, format!("{entry},{other}")),
        (&entry, format!("{other},{entry}")),
    ] {
        assert_eq!(raw.matches(member).count(), 1);
        let changed = raw.replacen(member, &duplicate, 1);
        assert!(matches!(serde_json::from_str::<CapabilityToken>(&changed), Err(e) if e.is_data()));
    }
    Ok(())
}

#[test]
fn token_and_link_are_closed_named_objects_with_key_ids() -> TestResult {
    let f = delegated()?;
    let wire = serde_json::to_value(&f.token)?;
    for (name, value) in [
        ("issuer", json!(f.pin.to_text())),
        ("subject", json!(f.subject.to_text())),
        ("algorithm", json!("ML-DSA-87")),
        ("signature", json!("ab".repeat(64))),
    ] {
        let mut changed = wire.clone();
        changed[name] = value;
        refuse_wire(&changed);
    }
    for (name, value) in [
        ("delegator", json!(f.delegator.to_text())),
        ("delegatee", json!(f.subject.to_text())),
        ("scope_hash", Value::Null),
        ("keys", wire["keys"].clone()),
        ("attenuations", json!([{"type": "widen_scope"}])),
    ] {
        let mut changed = wire.clone();
        changed["delegation_chain"][0][name] = value;
        refuse_wire(&changed);
    }
    let mut missing_hash = wire.clone();
    missing_hash["delegation_chain"][0]
        .as_object_mut()
        .ok_or("link object")?
        .remove("scope_hash");
    refuse_wire(&missing_hash);
    let mut with_table = serde_json::to_value(f.token.body())?;
    with_table["keys"] = wire["keys"].clone();
    assert!(serde_json::from_value::<CapabilityTokenBody>(with_table).is_err());
    Ok(())
}

// Every positional value has a positive named counterpart. In particular,
// the optional fields use real values so the non-null guard cannot explain
// why a sequence is rejected.
fn refuse_sequence<T: serde::de::DeserializeOwned>(
    named: &Value,
    fields: &[&str],
) -> TestResult<Value> {
    let mut members = named.as_object().ok_or("expected a record")?.clone();
    let mut ordered = Vec::with_capacity(fields.len());
    for name in fields {
        let value = members.remove(*name).ok_or("missing field")?;
        assert!(!value.is_null(), "null field {name}");
        ordered.push(value);
    }
    assert!(members.is_empty());
    let sequence = Value::Array(ordered);
    let _: T = serde_json::from_value(named.clone())?;
    let _: T = serde_json::from_slice(&serde_json::to_vec(named)?)?;
    assert!(serde_json::from_value::<T>(sequence.clone()).is_err());
    assert!(serde_json::from_slice::<T>(&serde_json::to_vec(&sequence)?).is_err());
    Ok(sequence)
}

#[test]
fn positional_refusals_do_not_depend_on_missing_or_null_members() -> TestResult {
    use chio_core_types::capability::attenuation::{compute_attenuation_witness, AttenuationProof};

    // These positives exercise decoding only. Signature verification over
    // the unmodified specimen is checked by delegated().
    let f = delegated()?;
    let mut wire = serde_json::to_value(&f.token)?;
    let hop = &mut wire["delegation_chain"][0];
    hop["attenuations"] = json!([]);
    hop["aggregate_budget"] = json!({
        "root_binding_digest": "ab".repeat(32),
        "max_invocations": 4
    });
    hop["cumulative_approval"] = json!({"bindings": [{
        "approval_budget_id": "budget-1",
        "approval_budget_epoch": 1,
        "currency": "USD",
        "root_binding_digest": "cd".repeat(32)
    }]});
    let link_order = [
        "capability_id",
        "delegator",
        "delegatee",
        "attenuations",
        "timestamp",
        "scope_hash",
        "aggregate_budget",
        "cumulative_approval",
        "signature",
    ];
    let positional_hop = refuse_sequence::<DelegationLink>(hop, &link_order)?;
    let mut link_body = hop.clone();
    link_body.as_object_mut().ok_or("link")?.remove("signature");
    refuse_sequence::<DelegationLinkBody>(&link_body, &link_order[..8])?;
    let mut nested = wire.clone();
    nested["delegation_chain"][0] = positional_hop;
    refuse_wire(&nested);

    let scope = &f.token.scope;
    wire["aggregate_invocation_budget"] = json!({"scope":"capability", "max_invocations":4});
    wire["caveats"] = json!([]);
    wire["scope_attenuations"] = json!([]);
    wire["attenuation_proof"] = serde_json::to_value(AttenuationProof {
        parent_scope_hash: scope_hash(scope)?,
        child_scope_hash: scope_hash(scope)?,
        normalized_subset_proof: compute_attenuation_witness(scope, scope)?,
    })?;
    wire["budget_share_bps"] = json!(10_000);
    let token_order = [
        "schema",
        "id",
        "issuer",
        "subject",
        "scope",
        "issued_at",
        "expires_at",
        "delegation_chain",
        "aggregate_invocation_budget",
        "caveats",
        "scope_attenuations",
        "attenuation_proof",
        "budget_share_bps",
        "signature",
        "keys",
    ];
    refuse_sequence::<CapabilityToken>(&wire, &token_order)?;
    let body_order = &token_order[1..9];
    let mut body = wire;
    body.as_object_mut()
        .ok_or("token")?
        .retain(|name, _| body_order.contains(&name.as_str()));
    refuse_sequence::<CapabilityTokenBody>(&body, body_order)?;
    Ok(())
}

fn corrupt(signature: &Signature) -> TestResult<Signature> {
    let mut bytes = *signature.as_bytes();
    bytes[0] ^= 1;
    Ok(Signature::from_bytes(&bytes)?)
}

#[test]
fn issuer_and_delegator_signatures_are_checked_independently() -> TestResult {
    let f = delegated()?;
    let mut token = f.token;
    let mut changed = token.clone();
    changed.expires_at += 1;
    assert!(!changed.verify_signature(&f.pin)?);
    let issuer_signature = token.signature.clone();
    token.signature = corrupt(&issuer_signature)?;
    assert!(!token.verify_signature(&f.pin)?);
    validate_delegation_chain(
        &token.delegation_chain,
        None,
        &f.pin.id(),
        token.keys.as_ref(),
    )?;

    token.signature = issuer_signature;
    let link = &mut token.delegation_chain[0];
    link.signature = corrupt(&link.signature)?;
    assert!(!link.verify_signature(&f.delegator)?);
    assert!(!token.verify_signature(&f.pin)?);

    // Even an issuer-authenticated envelope cannot replace the subject's signature.
    let (signed, _) = sign_wrapped_for_identity(
        &f.issuer,
        &f.pin,
        CHIO_CAPABILITY_SCHEMA,
        &token.signing_body(),
    )?;
    token.signature = signed.signature;
    verify_issuer(&token, &f.pin)?;
    assert!(matches!(
        validate_delegation_chain(
            &token.delegation_chain,
            None,
            &f.pin.id(),
            token.keys.as_ref(),
        ),
        Err(Error::DelegationChainBroken { .. })
    ));
    Ok(())
}
