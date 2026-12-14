use super::*;
use chio_kernel::finding_denial::FindingDenialCode;

#[test]
fn purchase_subject_enrollment_binds_context_tenant_and_usage() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase = debit_purchase(&fixture, "purchase:authenticated-tenant", 10);
    let subject = Keypair::from_seed(&[72; 32]).public_key();
    let other = Keypair::from_seed(&[74; 32]).public_key();
    let mut verifier = StaticPurchaseVerifier {
        purchase: purchase.clone(),
        tenant_id: Some("tenant-A".into()),
        subject_pins: Arc::new(DebitPins {
            fresh_purchaser: other.clone(),
            ..Default::default()
        }),
        admissions: Arc::new(AtomicU64::new(0)),
        reject_verification: false,
        reject_admission: false,
    };
    let request = "request:purchase:authenticated-tenant";
    let capability = "capability:purchase:authenticated-tenant";
    let resolve = |host: &StaticPurchaseVerifier, usage, key: &PublicKey| {
        host.resolve_purchase_subject(request, capability, &purchase, &key.id(), usage)
    };
    assert_eq!(
        resolve(&verifier, PurchaseSubjectUse::Historical, &subject),
        Ok(subject.clone())
    );
    for (usage, key) in [
        (PurchaseSubjectUse::Fresh, &subject),
        (PurchaseSubjectUse::Fresh, &other),
        (PurchaseSubjectUse::Historical, &other),
    ] {
        assert!(matches!(resolve(&verifier, usage, key),
            Err(error) if error.code() == FindingDenialCode::AuthorityInvalid));
    }
    let mut altered = purchase.clone();
    altered
        .authoritative_payment_operation_id
        .push_str(":other");
    for (request_id, capability_id, presented) in [
        ("other-request", capability, &purchase),
        (request, "other-capability", &purchase),
        (request, capability, &altered),
    ] {
        assert!(matches!(verifier.resolve_purchase_subject(
            request_id, capability_id, presented, &subject.id(), PurchaseSubjectUse::Historical,
        ), Err(error) if error.code() == FindingDenialCode::BindingMismatch));
    }
    verifier.subject_pins = Arc::new(DebitPins {
        historical_purchaser: other,
        ..Default::default()
    });
    assert_eq!(
        resolve(&verifier, PurchaseSubjectUse::Fresh, &subject),
        Ok(subject.clone())
    );
    assert!(
        matches!(resolve(&verifier, PurchaseSubjectUse::Historical, &subject),
        Err(error) if error.code() == FindingDenialCode::AuthorityInvalid)
    );
    verifier.subject_pins = Arc::new(DebitPins {
        fresh_allocation: subject.clone(),
        ..Default::default()
    });
    assert!(
        matches!(resolve(&verifier, PurchaseSubjectUse::Fresh, &subject),
        Err(error) if error.code() == FindingDenialCode::AuthorityInvalid)
    );
    verifier.subject_pins = Arc::new(DebitPins::default());
    verifier.tenant_id = Some("tenant-C".into());
    assert!(
        matches!(resolve(&verifier, PurchaseSubjectUse::Fresh, &subject),
        Err(error) if error.code() == FindingDenialCode::AuthorityInvalid)
    );
    assert_eq!(verifier.admissions.load(Ordering::SeqCst), 0);
}

#[test]
fn signed_allocation_and_enrolled_subject_do_not_prove_durable_funding() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let ledger = open_qualified(directory.path().join("pool.sqlite3"), ledger_domain())
        .test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase = debit_purchase(&fixture, "purchase:authenticated-tenant", 10);
    let verifier = StaticPurchaseVerifier {
        purchase: purchase.clone(),
        tenant_id: Some("tenant-A".into()),
        subject_pins: Arc::new(DebitPins::default()),
        admissions: Arc::new(AtomicU64::new(0)),
        reject_verification: false,
        reject_admission: false,
    };
    let subject = verifier
        .resolve_purchase_subject(
            "request:purchase:authenticated-tenant",
            "capability:purchase:authenticated-tenant",
            &purchase,
            &fixture.purchaser.public_key().id(),
            PurchaseSubjectUse::Fresh,
        )
        .test_expect("independently enrolled subject of the verified allocation");
    assert_eq!(subject.id(), fixture.allocation.body.purchaser_key);
    let operation = "a".repeat(64);
    let mut altered = purchase.clone();
    altered.accepted_price.units += 1;
    for (presented, tenant, denial) in [
        (&purchase, Some("tenant-A"), FindingDenialCode::Unavailable),
        (
            &altered,
            Some("tenant-A"),
            FindingDenialCode::BindingMismatch,
        ),
        (
            &purchase,
            Some("tenant-B"),
            FindingDenialCode::BindingMismatch,
        ),
        (&purchase, None, FindingDenialCode::BindingMismatch),
    ] {
        assert!(matches!(
            verifier.verify_funding(presented, &operation, tenant, &subject),
            Err(error) if error.code() == denial
        ));
    }
    assert_eq!(verifier.admissions.load(Ordering::SeqCst), 0);
    assert!(!ledger
        .contains_purchase(&purchase.purchase_intent_id)
        .test_expect("funding refusal did not reserve the purchase"));
}

#[test]
fn cognition_market_debit_refuses_an_unenrolled_authenticated_tenant_before_reservation() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase_id = "purchase:authenticated-tenant";
    let admissions = Arc::new(AtomicU64::new(0));
    let result = debit_at_with_policy_and_authority_and_tenant(
        &ledger,
        &fixture,
        purchase_id,
        10,
        2_000,
        None,
        None,
        Arc::clone(&admissions),
        false,
        Keypair::from_seed(&[99; 32]),
        fixture.authority.public_key(),
        false,
        Some("tenant-C"),
        SessionState::Ready,
    );
    assert_eq!(
        result,
        Err(FindingPoolDebitError::Ledger(
            FindingPoolLedgerError::Storage(
                "no test host enrollment for purchase and tenant".into(),
            )
        ))
    );
    assert_eq!(admissions.load(Ordering::SeqCst), 0);
    assert!(!ledger
        .contains_purchase(purchase_id)
        .test_expect("inspect refused purchase"));
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("read refused reservation"),
        None
    );
}

#[test]
fn cognition_market_debit_resolves_tenant_from_authenticated_session_context() {
    let directory = tempfile::tempdir().test_expect("create ledger directory");
    let database = directory.path().join("finding-pool.sqlite3");
    let ledger = open_qualified(&database, ledger_domain()).test_expect("open qualified ledger");
    let fixture = fixture(100, &ledger);
    let purchase_id = "purchase:authenticated-tenant";

    debit_at_with_policy_and_authority_and_tenant(
        &ledger,
        &fixture,
        purchase_id,
        10,
        2_000,
        None,
        None,
        Arc::new(AtomicU64::new(0)),
        false,
        Keypair::from_seed(&[99_u8; 32]),
        fixture.authority.public_key(),
        false,
        Some("tenant-A"),
        SessionState::Ready,
    )
    .test_expect("reserve against authenticated tenant context");

    let connection = rusqlite::Connection::open(&database).test_expect("open tenant ledger");
    let tenant_id: Option<String> = connection
        .query_row(
            "SELECT tenant_id FROM finding_pool_debits WHERE purchase_id = ?1",
            [purchase_id],
            |row| row.get(0),
        )
        .test_expect("load reserved tenant");
    assert_eq!(tenant_id.as_deref(), Some("tenant-A"));
    drop(connection);
    drop(ledger);
    let ledger = open_qualified(&database, ledger_domain()).test_expect("reopen tenant ledger");
    for tenant in ["tenant-B", "tenant-A"] {
        let replay = debit_at_with_policy_and_authority_and_tenant(
            &ledger,
            &fixture,
            purchase_id,
            10,
            2_000,
            None,
            None,
            Arc::new(AtomicU64::new(0)),
            false,
            Keypair::from_seed(&[99_u8; 32]),
            fixture.authority.public_key(),
            false,
            Some(tenant),
            SessionState::Ready,
        );
        if tenant == "tenant-B" {
            assert!(matches!(
                replay,
                Err(FindingPoolDebitError::Ledger(
                    FindingPoolLedgerError::ReplayConflict
                ))
            ));
        } else {
            assert_eq!(
                replay.test_expect("owned exact replay").purchase_id,
                purchase_id
            );
        }
    }
    assert_eq!(
        ledger
            .reserved_units(&fixture.body_ref)
            .test_expect("unchanged reservation"),
        Some(10)
    );
}
