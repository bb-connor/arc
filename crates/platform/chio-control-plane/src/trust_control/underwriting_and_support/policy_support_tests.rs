use super::*;

#[test]
fn capability_budget_report_reads_all_matching_rows_before_display_limit(
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let receipts = SqliteReceiptStore::open(directory.path().join("receipts.db"))?;
    let budgets = SqliteBudgetStore::open(directory.path().join("budgets.db"))?;
    for (capability, grant) in [("cap-a", 0), ("cap-a", 1), ("cap-b", 0)] {
        assert!(budgets.try_increment(capability, grant, None)?);
    }
    let query = OperatorReportQuery {
        capability_id: Some("cap-a".to_owned()),
        budget_limit: Some(1),
        ..OperatorReportQuery::default()
    };
    let report = build_budget_utilization_report(&receipts, &budgets, &query)
        .map_err(|response| format!("filtered report status {}", response.status()))?;
    assert_eq!(report.summary.matching_grants, 2);
    assert_eq!(report.summary.total_invocations, 2);
    assert_eq!(report.summary.returned_grants, 1);
    assert!(report.summary.truncated);
    let absent = build_budget_utilization_report(
        &receipts,
        &budgets,
        &OperatorReportQuery {
            capability_id: Some("absent".to_owned()),
            ..query
        },
    )
    .map_err(|response| format!("absent report status {}", response.status()))?;
    assert_eq!(absent.summary.matching_grants, 0);
    Ok(())
}

#[test]
fn schema_refusal_retains_receipt_http_conflict_status() {
    let error = super::trust_http_error_from_receipt_store(chio_kernel::ReceiptStoreError::Schema(
        chio_security_types::schema::SchemaRefusal::CatalogMismatch,
    ));
    assert_eq!(error.status, axum::http::StatusCode::CONFLICT);
    assert_eq!(
        error.message,
        "schema catalog differs from its canonical definition"
    );
}

mod liability_verification_keys {
    use chio_core::crypto::{
        AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signer,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn key(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn attestation_signer() -> RoleSigner {
        RoleSigner::new(
            AuthorityRole::TrustServiceAttestation,
            std::sync::Arc::new(Keypair::from_seed(&[9; 32])),
        )
    }

    fn own_capability(
        own: &PublicKey,
    ) -> Result<Box<dyn RoleKeyResolver>, Box<dyn std::error::Error>> {
        Ok(Box::new(DisjointRoleKeys::from_pins([(
            AuthorityRole::Capability,
            own.clone(),
        )])?))
    }

    /// A verifier that needs the capital principal under the Subject role.
    fn check_principal(
        keys: &LiabilityVerificationKeys<'_>,
        principal: &PublicKey,
    ) -> Result<PublicKey, CliError> {
        keys.verify(|resolver| {
            resolver
                .resolve(AuthorityRole::Subject, &principal.id())
                .ok_or("authority untrusted")
        })
    }

    fn not_pinned(result: Result<PublicKey, CliError>) -> bool {
        matches!(result, Err(error) if error.to_string().contains(CAPITAL_PRINCIPAL_NOT_PINNED))
    }

    #[test]
    fn pinned_capital_principal_resolves_under_subject_only() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let principal = key(2);
        let pins = [principal.clone()];
        let keys = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &pins,
        );
        assert_eq!(check_principal(&keys, &principal)?, principal);
        assert!(keys
            .resolve(AuthorityRole::Capability, &principal.id())
            .is_none());
        assert!(keys
            .resolve(AuthorityRole::TrustServiceAttestation, &principal.id())
            .is_none());
        assert_eq!(
            keys.resolve(AuthorityRole::Capability, &own.id()),
            Some(own)
        );
        Ok(())
    }

    #[test]
    fn unpinned_capital_principal_is_refused_by_name() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let pins = [key(2)];
        let keys = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &pins,
        );
        assert!(not_pinned(check_principal(&keys, &key(3))));
        let unconfigured = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &[],
        );
        assert!(not_pinned(check_principal(&unconfigured, &key(2))));
        Ok(())
    }

    #[test]
    fn own_service_key_is_never_a_capital_principal() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let unpinned = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &[],
        );
        assert!(not_pinned(check_principal(&unpinned, &own)));
        let pins = [own.clone()];
        let pinned_own = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &pins,
        );
        assert!(not_pinned(check_principal(&pinned_own, &own)));
        Ok(())
    }

    #[test]
    fn a_refusal_does_not_leak_into_the_next_verification() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let principal = key(2);
        let pins = [principal.clone()];
        let keys = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &pins,
        );
        assert!(not_pinned(check_principal(&keys, &key(3))));
        assert_eq!(check_principal(&keys, &principal)?, principal);
        Ok(())
    }

    #[test]
    fn attestation_resolves_only_the_provisioned_current_key() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let keys = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &[],
        );
        assert_eq!(
            keys.resolve(AuthorityRole::TrustServiceAttestation, &attestation.id()),
            Some(attestation.clone())
        );
        assert!(keys
            .resolve(AuthorityRole::TrustServiceAttestation, &key(8).id())
            .is_none());
        assert!(keys
            .resolve(AuthorityRole::TrustServiceAttestation, &own.id())
            .is_none());
        assert!(keys
            .resolve(AuthorityRole::Capability, &attestation.id())
            .is_none());
        Ok(())
    }

    #[test]
    fn attestation_key_is_never_a_capital_principal() -> TestResult {
        let own = key(1);
        let attestation_signer = attestation_signer();
        let attestation = attestation_signer.public_key()?;
        let pins = [attestation.clone()];
        let keys = LiabilityVerificationKeys::new(
            own_capability(&own)?,
            &attestation_signer,
            &attestation,
            &pins,
        );
        assert!(not_pinned(check_principal(&keys, &attestation)));
        Ok(())
    }
}
