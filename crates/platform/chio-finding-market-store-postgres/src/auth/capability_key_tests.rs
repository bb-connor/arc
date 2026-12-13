use super::*;

fn principal(id: &str, enabled: bool) -> Result<HostedPrincipal, HostedMarketStoreError> {
    Ok(HostedPrincipal {
        tenant_id: HostedTenantId::new("tenant-a").map_err(|_| HostedMarketStoreError::Tenant)?,
        principal_id: id.to_owned(),
        role: HostedPrincipalRole::Buyer,
        capability_key: Some(KeyId::from_bytes([0xab; 32])),
        enabled,
        created_at: 1,
        updated_at: 2,
    })
}

#[test]
fn stored_identity_is_optional_but_strict() -> Result<(), HostedMarketStoreError> {
    assert_eq!(stored_capability_key(None)?, None);
    assert_eq!(
        stored_capability_key(Some(&"ab".repeat(32)))?,
        Some(KeyId::from_bytes([0xab; 32]))
    );
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        "AB".repeat(32),
        "g".repeat(64),
        format!(" {}", "a".repeat(63)),
        "pk1.invalid".to_owned(),
    ] {
        assert!(matches!(
            stored_capability_key(Some(&invalid)),
            Err(HostedMarketStoreError::DigestMismatch)
        ));
    }
    Ok(())
}

#[test]
fn only_one_enabled_enrolled_owner_can_match() -> Result<(), HostedMarketStoreError> {
    assert_eq!(unique_capability_owner(std::iter::empty())?, None);
    assert_eq!(
        unique_capability_owner(std::iter::once(principal("a", false)))?,
        None
    );
    let owner = principal("a", true)?;
    assert_eq!(
        unique_capability_owner(std::iter::once(Ok(owner.clone())))?,
        Some(owner.clone())
    );
    let mut missing = owner;
    missing.capability_key = None;
    assert!(matches!(
        unique_capability_owner(std::iter::once(Ok(missing))),
        Err(HostedMarketStoreError::DigestMismatch)
    ));
    Ok(())
}

#[test]
fn ambiguous_ownership_is_rejected_before_filtering_disabled_rows() {
    for (first, second) in [(true, true), (true, false), (false, true)] {
        let matches = [principal("a", first), principal("b", second)];
        assert!(matches!(
            unique_capability_owner(matches.into_iter()),
            Err(HostedMarketStoreError::DigestMismatch)
        ));
    }
}
