use super::{
    FinancialSourceArtifactReferenceV1 as Reference, FinancialSourceArtifactRoleV1 as Role,
    FinancialSourceBundleArtifactV1 as Artifact, FinancialSourceDisclosureV1 as Disclosure,
    SignedBodyRef,
};

#[test]
fn bundled_digest_commits_to_the_ordered_statements() -> chio_core_types::Result<()> {
    let claim = Artifact {
        role: Role::Claim,
        artifact_schema: "claim.v1".into(),
        artifact_digest: SignedBodyRef::from_hex(&"ab".repeat(32))?,
        canonical_artifact: "first envelope".into(),
    };
    let member = Artifact {
        role: Role::Member,
        artifact_schema: "member.v1".into(),
        artifact_digest: SignedBodyRef::from_hex(&"cd".repeat(32))?,
        canonical_artifact: "member envelope".into(),
    };
    let digest = |artifacts| Disclosure::Bundled { artifacts }.statement_digest();
    let expected = digest(vec![claim.clone(), member.clone()])?;
    // Independently computed from the domain and sorted, compact JSON.
    assert_eq!(
        expected,
        "88afe7912b96a7f385a805eba1dac0876be3ffcc0b199316f2f2c5eced4b4d8d"
    );
    assert_ne!(digest(vec![member.clone(), claim.clone()])?, expected);
    assert_ne!(digest(vec![claim.clone()])?, expected);
    let mut carried = claim.clone();
    carried.canonical_artifact = "renewed envelope".into();
    assert_eq!(digest(vec![carried, member.clone()])?, expected);
    let mut new_role = claim.clone();
    new_role.role = Role::Member;
    let mut new_schema = claim.clone();
    new_schema.artifact_schema = "claim.v2".into();
    let mut new_statement = claim;
    new_statement.artifact_digest = SignedBodyRef::from_hex(&"ef".repeat(32))?;
    for changed in [new_role, new_schema, new_statement] {
        assert_ne!(digest(vec![changed, member.clone()])?, expected);
    }
    Ok(())
}

#[test]
fn resolver_digest_binds_the_resolver_and_artifact_id() -> chio_core_types::Result<()> {
    let body = SignedBodyRef::from_hex(&"cd".repeat(32))?;
    let digest = |resolver: &str, id: &str| {
        Disclosure::Resolver {
            resolver_id: resolver.into(),
            references: vec![Reference {
                role: Role::Member,
                artifact_schema: "member.v1".into(),
                artifact_digest: body,
                artifact_id: id.into(),
            }],
        }
        .statement_digest()
    };
    let expected = digest("trusted-test", "A")?;
    assert_eq!(
        expected,
        "ad96e05edecc975a59d8c0b3bb023b53ee81ded4cd6f1d996964f798d1640ff0"
    );
    assert_ne!(digest("other", "A")?, expected);
    assert_ne!(digest("trusted-test", "B")?, expected);
    Ok(())
}
