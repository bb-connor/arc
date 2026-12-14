use super::*;

fn scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "filesystem".into(),
            tool_name: "read_file".into(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..Default::default()
    }
}

#[test]
fn aggregate_issuance_retains_policy_refusals() -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let receipt_db = directory.path().join("receipts.db");
    let subject = Keypair::generate().public_key();
    for (reputation, assurance) in [
        (Some(test_policy()), None),
        (None, Some(test_runtime_assurance_policy())),
    ] {
        let host = Enrolled::new();
        let authority = wrap_capability_authority(
            host.source(),
            reputation,
            assurance,
            Some(&receipt_db),
            Some(&host.receipts),
            None,
        );
        assert!(matches!(
            authority.issue_aggregate_family_root(&subject, scope(), 300, 2),
            Err(KernelError::CapabilityIssuanceDenied(reason)) if reason.contains("policy tier")
        ));
        assert_eq!(host.selections(), 1);
    }
    Ok(())
}

#[test]
fn aggregate_issuance_persists_the_actual_signed_family_root(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let receipt_db = directory.path().join("receipts.db");
    let host = Enrolled::new();
    let subject = Keypair::generate().public_key();
    let authority = wrap_capability_authority(
        host.source(),
        None,
        None,
        Some(&receipt_db),
        Some(&host.receipts),
        None,
    );
    let scope = scope();
    let root = authority.issue_aggregate_family_root(&subject, scope.clone(), 300, 2)?;
    chio_kernel::authority::validate_issued_aggregate_family_root_response(
        &root,
        &subject,
        &scope,
        300,
        &host.issuer,
        2,
        chio_security_types::clock::UnixMillis::new(chio_test_support::clock::unix_millis()),
    )?;
    assert_eq!(host.selections(), 1);
    assert_eq!(root.issuer, host.issuer.id());
    assert!(root.verify_signature(&host.issuer)?);
    let stored = SqliteReceiptStore::open(&receipt_db, host.receipts.clone())?
        .get_capability_snapshot(&root.id)?
        .ok_or("missing root snapshot")?;
    assert_eq!(
        chio_core::canonical_json_bytes(&stored.signed_capability.ok_or("missing signed token")?)?,
        chio_core::canonical_json_bytes(&root)?
    );
    Ok(())
}

#[test]
fn legacy_authority_cannot_fall_back_to_an_unbudgeted_token(
) -> Result<(), Box<dyn std::error::Error>> {
    let host = Enrolled::new();
    let subject = Keypair::generate().public_key();
    let plain = wrap_capability_authority(host.source(), None, None, None, None, None)
        .issue_capability(&subject, scope(), 300)?;
    assert_eq!(host.selections(), 1);
    assert!(plain.verify_signature(&host.issuer)?);
    assert!(plain.aggregate_invocation_budget.is_none());

    let authority = wrap_capability_authority(
        host.fixed(FixedResponseAuthority {
            response: plain,
            current_issuer: host.issuer.clone(),
            trusted_issuers: vec![host.issuer.clone()],
        }),
        None,
        None,
        None,
        None,
        None,
    );
    let result = authority.issue_aggregate_family_root(&subject, scope(), 300, 2);
    assert!(result.is_err());
    assert!(matches!(
        result,
        Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason.contains("does not support aggregate family-root issuance")
    ));
    assert_eq!(host.selections(), 2);
    Ok(())
}
