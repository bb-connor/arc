//! Report signing uses the attestation signer held in service state. It
//! never reads, creates or writes authority seed or database custody.

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn feed_query() -> BehavioralFeedQuery {
    BehavioralFeedQuery {
        read_context: Some(chio_kernel::ReceiptReadContext::admin_service()),
        ..BehavioralFeedQuery::default()
    }
}

#[test]
fn behavioral_feed_signs_under_the_state_attestation_key_only() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let trust = TrustServiceConfig::test_receipt_trust();
    let receipts =
        SqliteReceiptStore::open(directory.path().join("receipts.sqlite3"), trust.clone())?;
    let attestation = crate::test_keys::tsa_signer();
    let feed = super::super::reports::build_signed_behavioral_feed(
        &receipts,
        None,
        &ExportSigners::new(Some(&attestation), None),
        &feed_query(),
        &trust,
    )?;
    let expected = crate::test_keys::public_key(crate::test_keys::TSA_SEED);
    assert_eq!(feed.signer, expected.id());
    feed.clone().verify(&crate::test_keys::pins(&[(
        chio_core::crypto::AuthorityRole::TrustServiceAttestation,
        crate::test_keys::TSA_SEED,
    )]))?;
    let capability_only = crate::test_keys::pins(&[(
        chio_core::crypto::AuthorityRole::Capability,
        crate::test_keys::TSA_SEED,
    )]);
    assert!(feed.verify(&capability_only).is_err());
    Ok(())
}

#[test]
fn behavioral_feed_without_an_attestation_signer_refuses_and_creates_no_custody() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let receipts_path = directory.path().join("receipts.sqlite3");
    let trust = TrustServiceConfig::test_receipt_trust();
    let receipts = SqliteReceiptStore::open(&receipts_path, trust.clone())?;
    let before = std::fs::read_dir(directory.path())?.count();
    let error = super::super::reports::build_signed_behavioral_feed(
        &receipts,
        None,
        &ExportSigners::new(None, None),
        &feed_query(),
        &trust,
    )
    .err()
    .ok_or("behavioral feed signed without an attestation signer")?;
    assert!(error
        .to_string()
        .contains(TRUST_SERVICE_ATTESTATION_UNAVAILABLE));
    assert_eq!(std::fs::read_dir(directory.path())?.count(), before);
    Ok(())
}
