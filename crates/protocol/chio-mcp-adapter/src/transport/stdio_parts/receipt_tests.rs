//! Receipt-only checks. No child, native launcher or persistent store is needed.
use super::*;
use chio_core::{Keypair, PublicKey};
use chio_test_support::prelude::*;

fn receipt_authority() -> (RoleSigner, PublicKey) {
    let key = Keypair::generate();
    let pin = key.public_key();
    (RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)), pin)
}

fn rejection(signer: &RoleSigner, pin: &PublicKey, attempt: &str) -> ChioReceipt {
    let context = chio_cage::CageReceiptSigningContext::new(
        "capability-one",
        "tool-server",
        "tool-name",
        "a".repeat(64),
        Some("tenant-one".into()),
    )
    .test_unwrap();
    let failure = chio_cage::CageEnforcementFailure::new(
        chio_cage::CageEnforcementFailureCode::InvalidPlan,
        "preparation",
    )
    .test_unwrap();
    let record = chio_cage::CageEnforcementRecord::rejected(failure).test_unwrap();
    let body = chio_cage::CageReceiptBody::new(attempt, None, record, 1_000, 2_000).test_unwrap();
    chio_cage::sign_cage_receipt(body, &context, signer, pin).test_unwrap()
}

#[test]
fn role_and_exact_signer_are_both_required() {
    let key = Keypair::generate();
    let pin = key.public_key();
    let wrong_role = RoleSigner::new(AuthorityRole::Capability, Arc::new(key.clone()));
    let receipt = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    CageReceiptPersistence::require_receipt_signer(&receipt, &pin).test_unwrap();
    assert!(CageReceiptPersistence::require_receipt_signer(&wrong_role, &pin).is_err());
    let other = Keypair::generate().public_key();
    assert!(CageReceiptPersistence::require_receipt_signer(&receipt, &other).is_err());
}

#[test]
fn admitted_manifest_and_cage_receipts_must_use_distinct_keys() {
    let manifest = Keypair::generate().public_key();
    let (signer, receipt_pin) = receipt_authority();
    CageReceiptPersistence::require_receipt_signer(&signer, &receipt_pin).test_unwrap();
    CageRequiredLaunch::require_distinct_launch_keys(manifest.id(), &receipt_pin).test_unwrap();
    assert!(matches!(
        CageRequiredLaunch::require_distinct_launch_keys(receipt_pin.id(), &receipt_pin),
        Err(AdapterError::ConnectionFailed(_))
    ));
}

#[test]
fn retry_returns_the_stored_signature_over_the_same_authenticated_body() {
    let (signer, pin) = receipt_authority();
    let stored = rejection(&signer, &pin, "attempt-one");
    let retry = rejection(&signer, &pin, "attempt-one");
    assert_ne!(stored.signature.as_bytes(), retry.signature.as_bytes());
    assert_eq!(stored.id, retry.id);
    assert_eq!(
        receipt_body_ref(&stored).test_unwrap(),
        receipt_body_ref(&retry).test_unwrap()
    );
    let mut writes = 0;
    let mut reads = 0;
    let retained = CageReceiptPersistence::persist_and_read_back(
        &retry,
        &pin,
        |offered| {
            writes += 1;
            assert_eq!(offered.signature.as_bytes(), retry.signature.as_bytes());
            Ok(())
        },
        |id| {
            reads += 1;
            assert_eq!(id, retry.id);
            Ok(Some(stored.clone()))
        },
    )
    .test_unwrap();
    assert_eq!((writes, reads), (1, 1));
    assert_eq!(retained.signature.as_bytes(), stored.signature.as_bytes());
    assert_eq!(retained.metadata, stored.metadata);
}

#[test]
fn a_matching_id_or_body_reference_cannot_replace_readback_verification() {
    let (signer, pin) = receipt_authority();
    let original = rejection(&signer, &pin, "attempt-one");
    let other_attempt = rejection(&signer, &pin, "attempt-two");
    let (foreign, foreign_pin) = receipt_authority();
    let wrong_authority = rejection(&foreign, &foreign_pin, "attempt-one");
    let mut bad_signature = original.clone();
    bad_signature.signature = other_attempt.signature.clone();
    assert_eq!(
        receipt_body_ref(&bad_signature).test_unwrap(),
        receipt_body_ref(&original).test_unwrap()
    );
    let mut wrong_signer = original.clone();
    wrong_signer.signer = foreign_pin.id();
    let mut bad_action = original.clone();
    bad_action.action.parameters = json!({"attempt_id":"attempt-two"});
    let mut bad_metadata = original.clone();
    bad_metadata.metadata = None;
    for loaded in [
        bad_signature,
        wrong_signer,
        bad_action,
        bad_metadata,
        other_attempt,
        wrong_authority,
    ] {
        assert!(CageReceiptPersistence::persist_and_read_back(
            &original,
            &pin,
            |_| Ok(()),
            |_| Ok(Some(loaded)),
        )
        .is_err());
    }
}

#[test]
fn refusal_never_retries_an_append_or_reads_past_an_unsuccessful_write() {
    let (signer, pin) = receipt_authority();
    let original = rejection(&signer, &pin, "attempt-one");
    let mut writes = 0;
    let mut reads = 0;
    for expected in [Keypair::generate().public_key(), pin.clone()] {
        let result = CageReceiptPersistence::persist_and_read_back(
            &original,
            &expected,
            |_| {
                writes += 1;
                Err(ReceiptStoreError::OutputWithheld)
            },
            |_| {
                reads += 1;
                Ok(Some(original.clone()))
            },
        );
        assert!(result.is_err());
    }
    assert_eq!((writes, reads), (1, 0));
    for result in [Ok(None), Err(ReceiptStoreError::OutputWithheld)] {
        assert!(CageReceiptPersistence::persist_and_read_back(
            &original,
            &pin,
            |_| {
                writes += 1;
                Ok(())
            },
            |_| {
                reads += 1;
                result
            },
        )
        .is_err());
    }
    assert_eq!((writes, reads), (3, 2));
}
