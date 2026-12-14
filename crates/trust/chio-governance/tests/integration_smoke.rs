use chio_governance::generic::GenericGovernanceAuthorityScope;

#[test]
fn governance_authority_scope_validates_non_empty_namespace() {
    let valid = GenericGovernanceAuthorityScope {
        namespace: "registry/health".to_string(),
        allowed_listing_operator_ids: vec!["operator-1".to_string()],
        allowed_actor_kinds: Vec::new(),
        policy_reference: None,
    };
    assert!(valid.validate().is_ok());

    let invalid = GenericGovernanceAuthorityScope {
        namespace: String::new(),
        ..valid
    };
    assert!(invalid.validate().is_err());
}

#[test]
fn destructive_step_requires_independent_capability_and_governance_pins(
) -> chio_core_types::Result<()> {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
    use chio_governance::authorization::{
        verify_destructive_authorization, GovernanceReceiptArtifact, GovernanceReceiptCaseKind,
        SignedGovernanceReceipt, GOVERNANCE_RECEIPT_SCHEMA_V1,
    };
    use chio_governance::lease::{
        verify_capability_lease, CapabilityLeaseActionClass, CapabilityLeaseArtifact,
        SignedCapabilityLease, CAPABILITY_LEASE_SCHEMA_V1,
    };
    use std::sync::Arc;

    let capability = Arc::new(Keypair::generate());
    let governance = Arc::new(Keypair::generate());
    let issuer = (AuthorityRole::Capability, capability.public_key());
    let authority = (AuthorityRole::GovernanceAuthority, governance.public_key());
    let both = DisjointRoleKeys::from_pins([issuer.clone(), authority.clone()])?;
    let scope = "a".repeat(64);
    let step = "b".repeat(64);
    let lease = SignedCapabilityLease::sign(
        CapabilityLeaseArtifact {
            schema: CAPABILITY_LEASE_SCHEMA_V1.into(),
            lease_id: "lease".into(),
            issuer: "issuer".into(),
            subject: "subject".into(),
            scope_digest: scope.clone(),
            action_class: CapabilityLeaseActionClass::NarrowDestructive,
            issued_at_unix_ms: 10,
            expires_at_unix_ms: 20,
        },
        &RoleSigner::new(issuer.0, capability),
    )?;
    let receipt = SignedGovernanceReceipt::sign(
        GovernanceReceiptArtifact {
            schema: GOVERNANCE_RECEIPT_SCHEMA_V1.into(),
            receipt_id: "receipt".into(),
            authorizing_kernel: "kernel".into(),
            case_kind: GovernanceReceiptCaseKind::DestructiveAuthorization,
            authorized_lease_id: "lease".into(),
            workflow_id: "workflow".into(),
            step_sha256: step.clone(),
            issued_at_unix_ms: 10,
            expires_at_unix_ms: 20,
        },
        &RoleSigner::new(authority.0, governance),
    )?;
    let check_lease = |keys: &DisjointRoleKeys| verify_capability_lease(&lease, keys, &scope, 10);
    let check_receipt = |keys: &DisjointRoleKeys| {
        verify_destructive_authorization(&receipt, keys, "lease", "workflow", &step, 10)
    };
    assert!(check_lease(&both).is_ok());
    assert!(check_receipt(&both).is_ok());
    assert!(check_lease(&DisjointRoleKeys::from_pins([authority])?).is_err());
    assert!(check_receipt(&DisjointRoleKeys::from_pins([issuer])?).is_err());
    Ok(())
}
