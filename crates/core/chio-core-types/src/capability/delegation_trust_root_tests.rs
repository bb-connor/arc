use alloc::sync::Arc;

use super::attenuation::{
    scope_hash, validate_delegation_chain, validate_delegation_chain_with_trust_root,
    DelegationLink, DelegationLinkBody, ScopeHash, CHIO_DELEGATION_LINK_SCHEMA,
};
use super::scope::{ChioScope, Operation, ToolGrant};
use super::tests::{delegator_keys, subject_signer};
use crate::crypto::{sign_wrapped_for_identity, verify_wrapped, KeyId, KeySet, Keypair};
use crate::error::Error;

fn grant_hash(max_invocations: u32) -> ScopeHash {
    scope_hash(&ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv".to_string(),
            tool_name: "tool".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![],
            max_invocations: Some(max_invocations),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    })
    .unwrap()
}

fn signed_link(
    capability_id: &str,
    delegator: &Arc<Keypair>,
    delegatee: &Keypair,
    timestamp: u64,
    scope_hash: ScopeHash,
) -> DelegationLink {
    DelegationLink::sign(
        DelegationLinkBody {
            capability_id: capability_id.to_string(),
            delegator: delegator.public_key().id(),
            delegatee: delegatee.public_key().id(),
            attenuations: vec![],
            timestamp,
            scope_hash,
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(delegator),
    )
    .unwrap()
}

#[test]
fn delegation_chain_trust_root_accepts_matching_first_scope_hash() {
    let issuer = Keypair::generate().public_key().id();
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Keypair::generate();
    let root_hash = grant_hash(10);
    let link = signed_link("cap-root", &kp_a, &kp_b, 100, root_hash.clone());
    let keys = delegator_keys(&[kp_a.public_key()]);

    assert!(link.verify_signature(&kp_a.public_key()).unwrap());
    assert!(matches!(
        link.verify_signature(&kp_b.public_key()),
        Err(Error::SignerKeyMismatch)
    ));
    validate_delegation_chain_with_trust_root(&[link], None, &root_hash, &issuer, Some(&keys))
        .unwrap();
}

#[test]
fn delegation_chain_trust_root_rejects_mismatched_first_scope_hash() {
    let issuer = Keypair::generate().public_key().id();
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Keypair::generate();
    let root_hash = grant_hash(10);
    let chain = [signed_link("cap-root", &kp_a, &kp_b, 100, grant_hash(11))];
    let keys = delegator_keys(&[kp_a.public_key()]);

    validate_delegation_chain(&chain, None, &issuer, Some(&keys)).unwrap();
    let err =
        validate_delegation_chain_with_trust_root(&chain, None, &root_hash, &issuer, Some(&keys))
            .unwrap_err();
    assert!(
        matches!(err, Error::DelegationChainBroken { reason } if reason.contains("trust root"))
    );
}

#[test]
fn delegation_chain_trust_root_rejects_multi_hop_without_per_hop_witnesses() {
    let issuer = Keypair::generate().public_key().id();
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();
    let root_hash = grant_hash(10);
    let chain = [
        signed_link("cap-root", &kp_a, &kp_b, 100, root_hash.clone()),
        signed_link("cap-hop-1", &kp_b, &kp_c, 200, grant_hash(11)),
    ];
    let keys = delegator_keys(&[kp_a.public_key(), kp_b.public_key()]);

    validate_delegation_chain(&chain, None, &issuer, Some(&keys)).unwrap();
    let err =
        validate_delegation_chain_with_trust_root(&chain, None, &root_hash, &issuer, Some(&keys))
            .unwrap_err();
    assert!(
        matches!(err, Error::DelegationChainBroken { reason } if reason.contains("per-hop child-scope"))
    );
}

#[test]
fn delegation_chain_trust_root_requires_exact_nonissuer_delegator_keys() {
    let issuer = Keypair::generate().public_key().id();
    let delegator = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let root_hash = grant_hash(10);
    let chain = [signed_link(
        "cap-root",
        &delegator,
        &delegatee,
        100,
        root_hash.clone(),
    )];
    let keys = delegator_keys(&[delegator.public_key()]);
    let check = |issuer: &KeyId, keys: Option<&KeySet>| {
        validate_delegation_chain_with_trust_root(&chain, None, &root_hash, issuer, keys)
    };

    check(&issuer, Some(&keys)).unwrap();
    // The table is exact, so the issuer exclusion is the only reason to refuse it.
    assert!(matches!(
        check(&delegator.public_key().id(), Some(&keys)),
        Err(Error::InvalidKeyId(_))
    ));
    let empty = delegator_keys(&[]);
    let wrong = delegator_keys(&[delegatee.public_key()]);
    let extra = delegator_keys(&[delegator.public_key(), delegatee.public_key()]);
    for table in [None, Some(&empty), Some(&wrong), Some(&extra)] {
        assert!(matches!(check(&issuer, table), Err(Error::InvalidKeyId(_))));
    }
}

#[test]
fn delegation_chain_rejects_a_link_signed_by_another_carried_delegator() {
    let issuer = Keypair::generate().public_key().id();
    let kp_a = Arc::new(Keypair::generate());
    let kp_b = Arc::new(Keypair::generate());
    let kp_c = Keypair::generate();
    let mut chain = [
        signed_link("cap-root", &kp_a, &kp_b, 100, grant_hash(10)),
        signed_link("cap-hop-1", &kp_b, &kp_c, 200, grant_hash(5)),
    ];
    let keys = delegator_keys(&[kp_a.public_key(), kp_b.public_key()]);
    validate_delegation_chain(&chain, None, &issuer, Some(&keys)).unwrap();

    // The second delegator signs the exact first body, which still names A.
    let body = chain[0].body();
    let other = subject_signer(&kp_b);
    assert!(matches!(
        DelegationLink::sign(body.clone(), &other),
        Err(Error::SignerKeyMismatch)
    ));
    let (outcome, _) = sign_wrapped_for_identity(
        &other,
        &kp_b.public_key(),
        CHIO_DELEGATION_LINK_SCHEMA,
        &body,
    )
    .unwrap();
    verify_wrapped(
        &kp_b.public_key(),
        CHIO_DELEGATION_LINK_SCHEMA,
        &body,
        &outcome.signature,
    )
    .unwrap();
    chain[0].signature = outcome.signature;
    assert!(!chain[0].verify_signature(&kp_a.public_key()).unwrap());
    assert!(matches!(
        validate_delegation_chain(&chain, None, &issuer, Some(&keys)),
        Err(Error::DelegationChainBroken { reason }) if reason == "signature invalid at link index 0"
    ));
}

#[test]
fn delegation_link_requires_lowercase_sha256_scope_hash() {
    let delegator = Arc::new(Keypair::generate());
    let delegatee = Keypair::generate();
    let link = signed_link("cap-root", &delegator, &delegatee, 100, grant_hash(10));
    let wire = serde_json::to_value(&link).unwrap();
    let restored: DelegationLink = serde_json::from_value(wire.clone()).unwrap();
    assert!(restored.verify_signature(&delegator.public_key()).unwrap());

    for hash in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        let mut body = link.body();
        body.scope_hash = hash.clone();
        assert!(matches!(
            DelegationLink::sign(body, &subject_signer(&delegator)),
            Err(Error::DelegationChainBroken { reason }) if reason.contains("scope hash")
        ));
        let mut malformed = wire.clone();
        malformed["scope_hash"] = serde_json::Value::String(hash);
        let err = serde_json::from_value::<DelegationLink>(malformed).unwrap_err();
        assert!(
            err.is_data() && err.to_string().contains("scope hash"),
            "{err}"
        );
    }
}
