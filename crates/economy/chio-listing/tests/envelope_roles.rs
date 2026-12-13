use chio_core_types::{
    crypto::{AuthorityRole, DisjointRoleKeys, KeySet, Keypair, RoleSigner},
    Error, Result,
};
use chio_listing::{
    GenericListingBoundary, GenericNamespaceArtifact, GenericNamespaceLifecycleState,
    GenericNamespaceOwnership, SignedGenericNamespace, GENERIC_NAMESPACE_ARTIFACT_SCHEMA,
};
use std::sync::Arc;

fn namespace() -> GenericNamespaceArtifact {
    GenericNamespaceArtifact {
        schema: GENERIC_NAMESPACE_ARTIFACT_SCHEMA.into(),
        namespace_id: "registry.chio.example".into(),
        lifecycle_state: GenericNamespaceLifecycleState::Active,
        ownership: GenericNamespaceOwnership {
            namespace: "https://registry.chio.example".into(),
            owner_id: "operator-a".into(),
            owner_name: None,
            registry_url: "https://registry.chio.example".into(),
            signer: Keypair::generate().public_key().id(),
            registered_at: 1,
            transferred_from_owner_id: None,
        },
        boundary: GenericListingBoundary::default(),
    }
}

#[test]
fn namespace_requires_a_resolved_governance_key_even_with_a_bad_signature() -> Result<()> {
    let key = Arc::new(Keypair::generate());
    let role = AuthorityRole::GovernanceAuthority;
    let signer = RoleSigner::new(role, key.clone());
    let mut signed = SignedGenericNamespace::sign(namespace(), &signer)?;
    let pins = DisjointRoleKeys::from_pins([(role, key.public_key())])?;
    signed.clone().verify(&pins)?;
    let original = signed.body_ref()?;
    signed.signature = SignedGenericNamespace::sign(namespace(), &signer)?.signature;
    assert_eq!(signed.body_ref()?, original);
    for keys in [
        DisjointRoleKeys::from_pins([])?,
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, key.public_key())])?,
    ] {
        assert!(matches!(
            signed.clone().verify(&keys),
            Err(Error::UnresolvedSigner {
                role: AuthorityRole::GovernanceAuthority
            })
        ));
    }
    assert!(signed.verify(&pins).is_err());
    Ok(())
}

#[test]
fn side_keys_refuse_substitution_and_duplicates() {
    let key = Keypair::generate().public_key();
    let other = Keypair::generate().public_key();
    assert!(KeySet::from_untrusted_entries([(key.id(), other)]).is_err());
    assert!(KeySet::from_untrusted_keys([key.clone(), key]).is_err());
}

#[test]
fn namespace_reference_binds_signer_and_survives_resigning() -> Result<()> {
    let body = namespace();
    let signer = || {
        RoleSigner::new(
            AuthorityRole::GovernanceAuthority,
            Arc::new(Keypair::generate()),
        )
    };
    let first = signer();
    let reference = SignedGenericNamespace::sign(body.clone(), &first)?.body_ref()?;
    assert_eq!(
        reference,
        SignedGenericNamespace::sign(body.clone(), &first)?.body_ref()?
    );
    assert_ne!(
        reference,
        SignedGenericNamespace::sign(body, &signer())?.body_ref()?
    );
    Ok(())
}
