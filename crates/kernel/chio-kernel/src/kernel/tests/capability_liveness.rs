use super::*;
use chio_core::canonical::canonical_json_bytes;
use chio_core_types::capability::attenuation::{delegate, DelegationParent};
use chio_core_types::crypto::{AuthorityRole, KeySet, RoleSigner};
use chio_core_types::delegation_receipt::ScopeAttenuation;

fn liveness_kernel(policy: &ChioScope) -> (ChioKernel, PublicKey) {
    let mut config = make_config();
    let pin = config
        .authorities
        .slot_keys()
        .find(|(role, _)| *role == AuthorityRole::Capability)
        .expect("configured Capability slot")
        .1
        .clone();
    config.capability_trust_roots.insert(
        pin.id(),
        scope_hash(policy).expect("independent policy scope"),
    );
    (make_kernel(config), pin)
}

#[test]
fn retained_capability_liveness_revalidates_signed_subject_time_and_current_authority(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = current_unix_timestamp();
    let subject = make_keypair().public_key();
    let other_subject = make_keypair().public_key();
    assert_ne!(other_subject.id(), subject.id());
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let (mut kernel, pin) = liveness_kernel(&scope);
    let original = kernel.authority_snapshot();
    let issuer = original.authorities().capability();
    let token = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "retained-liveness-parent".into(),
            issuer: pin.id(),
            subject: subject.id(),
            scope,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(300),
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        issuer,
    )?;
    assert!(token.verify_signature(&pin)?);
    assert_eq!(token.subject, subject.id());
    assert!(kernel
        .verify_retained_capability_liveness(&token.id, &subject.id())
        .is_err());
    let path = unique_receipt_db_path("chio-retained-liveness");
    let store = Arc::new(SqliteReceiptStore::open(&path)?);
    store.record_capability_snapshot(&token, None)?;
    kernel.set_receipt_store_handle(store.clone())?;
    assert_eq!(
        canonical_json_bytes(
            &kernel.verify_retained_capability_liveness(&token.id, &subject.id())?
        )?,
        canonical_json_bytes(&token)?
    );
    assert!(kernel
        .verify_retained_capability_liveness("absent", &subject.id())
        .is_err());
    assert!(kernel
        .verify_retained_capability_liveness(&token.id, &other_subject.id())
        .is_err());
    for mutation in [
        "UPDATE capability_lineage SET signed_capability_json = NULL",
        "UPDATE capability_lineage SET subject_key = 'substituted'",
        "UPDATE capability_lineage SET expires_at = expires_at + 1",
    ] {
        store.connection()?.execute(mutation, [])?;
        assert!(
            kernel
                .verify_retained_capability_liveness(&token.id, &subject.id())
                .is_err(),
            "{mutation}"
        );
        store.record_capability_snapshot(&token, None)?;
    }
    let mut expired = token.body();
    expired.issued_at = now.saturating_sub(200);
    expired.expires_at = now.saturating_sub(100);
    let expired = CapabilityToken::sign(expired, issuer)?;
    assert!(expired.verify_signature(&pin)?);
    store.record_capability_snapshot(&expired, None)?;
    assert!(kernel
        .verify_retained_capability_liveness(&token.id, &subject.id())
        .is_err());
    let foreign = make_keypair();
    let mut untrusted = token.body();
    let foreign_pin = foreign.public_key();
    assert!(original
        .current_capability_issuer(&foreign_pin.id())
        .is_none());
    untrusted.issuer = foreign_pin.id();
    let foreign = RoleSigner::new(AuthorityRole::Capability, Arc::new(foreign));
    let untrusted = CapabilityToken::sign(untrusted, &foreign)?;
    assert!(untrusted.verify_signature(&foreign_pin)?);
    store.record_capability_snapshot(&untrusted, None)?;
    assert!(kernel
        .verify_retained_capability_liveness(&token.id, &subject.id())
        .is_err());
    store.record_capability_snapshot(&token, None)?;
    assert_eq!(
        canonical_json_bytes(
            &kernel.verify_retained_capability_liveness(&token.id, &subject.id())?
        )?,
        canonical_json_bytes(&token)?
    );
    kernel.with_revocation_store(|revocations| Ok(revocations.revoke(&token.id)?))?;
    assert!(kernel
        .verify_retained_capability_liveness(&token.id, &subject.id())
        .is_err());
    Ok(())
}

#[test]
fn retained_capability_liveness_rejects_revoked_delegation_ancestors(
) -> Result<(), Box<dyn std::error::Error>> {
    let now = current_unix_timestamp();
    let parent_subject = make_keypair();
    let child_subject = make_keypair().public_key();
    let mut grant = make_grant("srv-a", "read_file");
    grant.operations.push(Operation::Delegate);
    let policy = make_scope(vec![grant]);
    let (mut kernel, pin) = liveness_kernel(&policy);
    let original = kernel.authority_snapshot();
    let issuer = original.authorities().capability();
    let trusted_scope_hash = original
        .trusted_scope_hash(&pin.id())
        .expect("configured policy");
    let parent_pin = parent_subject.public_key();
    assert_ne!(parent_pin.id(), child_subject.id());
    let delegator = RoleSigner::new(AuthorityRole::Subject, Arc::new(parent_subject));
    let root = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "retained-liveness-root".into(),
            issuer: pin.id(),
            subject: parent_pin.id(),
            scope: policy.clone(),
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(300),
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        issuer,
    )?;
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    assert!(root.verify_signature(&pin)?);
    let expires_at = now.saturating_add(200);
    let delegated = delegate(
        DelegationParent {
            token: &root,
            issuer_key: &pin,
            trusted_scope_hash: &trusted_scope_hash,
        },
        &scope,
        &delegator,
        &child_subject,
        ScopeAttenuation {
            steps: vec![],
            child_expires_at: Some(expires_at),
            budget_share_bps: None,
        },
        now,
        [21; 16],
    )?;
    assert!(delegated.link.verify_signature(&parent_pin)?);
    let proof = AttenuationProof {
        parent_scope_hash: trusted_scope_hash,
        child_scope_hash: scope_hash(&scope)?,
        normalized_subset_proof: compute_attenuation_witness(&policy, &scope)?,
    };
    let child = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: CapabilityTokenBody {
                id: "retained-liveness-child".into(),
                issuer: pin.id(),
                subject: child_subject.id(),
                scope,
                issued_at: now,
                expires_at,
                delegation_chain: vec![delegated.link],
                aggregate_invocation_budget: None,
            },
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        KeySet::from_untrusted_keys([parent_pin.clone()])?,
        issuer,
    )?;
    assert!(child.verify_signature(&pin)?);
    assert_eq!(child.subject, child_subject.id());
    let store = Arc::new(SqliteReceiptStore::open(unique_receipt_db_path(
        "chio-retained-liveness-ancestor",
    ))?);
    store.record_capability_snapshot(&root, None)?;
    store.record_capability_snapshot(&child, Some(&root.id))?;
    kernel.set_receipt_store_handle(store)?;
    assert!(kernel
        .verify_retained_capability_liveness(&child.id, &parent_pin.id())
        .is_err());
    assert_eq!(
        canonical_json_bytes(
            &kernel.verify_retained_capability_liveness(&child.id, &child_subject.id())?
        )?,
        canonical_json_bytes(&child)?
    );
    kernel.with_revocation_store(|revocations| Ok(revocations.revoke(&root.id)?))?;
    assert!(kernel
        .verify_retained_capability_liveness(&child.id, &child_subject.id())
        .is_err());
    Ok(())
}
