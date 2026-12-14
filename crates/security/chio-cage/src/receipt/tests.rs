use super::*;
use crate::{CageEnforcementFailure, CageEnforcementFailureCode};
use chio_core::crypto::{AuthorityRole, Keypair, Signer, SigningMessage, SigningOutcome};
use chio_core::error::Error;
use chio_test_support::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

#[derive(Clone, Copy)]
enum Behavior {
    Stable,
    ChangeBeforeSign,
    ChangeOutcome,
    ChangeAfterSign,
    Unavailable,
    NoEntropy,
}

struct Backend {
    enrolled: Keypair,
    other: Keypair,
    behavior: Behavior,
    reads: AtomicUsize,
    calls: AtomicUsize,
    reads_after_sign: AtomicUsize,
}

impl Signer for Backend {
    fn public_key(&self) -> Result<PublicKey, Error> {
        let initial = self.reads.fetch_add(1, SeqCst) == 0;
        let signed = self.calls.load(SeqCst) != 0;
        let changed = match self.behavior {
            Behavior::ChangeBeforeSign => !initial,
            Behavior::ChangeOutcome => signed,
            // RoleSigner samples the key once after signing. Rotate after
            // that sample, before the launch pin is checked again.
            Behavior::ChangeAfterSign => signed && self.reads_after_sign.fetch_add(1, SeqCst) > 0,
            Behavior::Stable | Behavior::Unavailable | Behavior::NoEntropy => false,
        };
        Ok(if changed {
            self.other.public_key()
        } else {
            self.enrolled.public_key()
        })
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, Error> {
        self.calls.fetch_add(1, SeqCst);
        match self.behavior {
            Behavior::Unavailable => Err(Error::SigningFailed("offline".into())),
            Behavior::NoEntropy => Err(Error::EntropyUnavailable),
            Behavior::ChangeOutcome => Signer::sign(&self.other, message),
            _ => Signer::sign(&self.enrolled, message),
        }
    }
}

fn fixture(behavior: Behavior) -> (Arc<Backend>, RoleSigner, PublicKey) {
    let enrolled = Keypair::generate();
    let pin = enrolled.public_key();
    let backend = Arc::new(Backend {
        enrolled,
        other: Keypair::generate(),
        behavior,
        reads: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
        reads_after_sign: AtomicUsize::new(0),
    });
    let signer = RoleSigner::new(AuthorityRole::Receipt, backend.clone());
    (backend, signer, pin)
}

fn rejected() -> CageReceiptBody {
    let failure = CageEnforcementFailure::new(CageEnforcementFailureCode::InvalidPlan, "admission")
        .test_unwrap();
    CageReceiptBody::new(
        "failed-launch",
        None,
        CageEnforcementRecord::rejected(failure).test_unwrap(),
        8_000,
        9_000,
    )
    .test_unwrap()
}

fn context() -> CageReceiptSigningContext {
    CageReceiptSigningContext::new("cap", "server", "launch", "a".repeat(64), None).test_unwrap()
}

#[test]
fn wrong_role_pin_or_content_never_reaches_signing() {
    let (backend, signer, pin) = fixture(Behavior::Stable);
    let wrong_role = RoleSigner::new(AuthorityRole::Manifest, backend.clone());
    assert!(matches!(
        sign_cage_receipt(rejected(), &context(), &wrong_role, &pin),
        Err(CageReceiptError::UntrustedSigner)
    ));
    assert_eq!(backend.reads.load(SeqCst), 0);
    let mut prepared = prepare_cage_receipt(rejected(), &context(), pin).test_unwrap();
    prepared.body.content_hash = "0".repeat(64);
    assert!(matches!(
        prepared.sign(&signer),
        Err(CageReceiptError::Chio(Error::CanonicalJson(_)))
    ));
    assert_eq!(backend.reads.load(SeqCst), 0);
    let other = backend.other.public_key();
    assert!(matches!(
        sign_cage_receipt(rejected(), &context(), &signer, &other),
        Err(CageReceiptError::UntrustedSigner)
    ));
    assert_eq!(backend.calls.load(SeqCst), 0);
}

#[test]
fn rotation_during_selection_custody_or_return_never_releases_a_receipt() {
    for (behavior, calls) in [
        (Behavior::ChangeBeforeSign, 0),
        (Behavior::ChangeOutcome, 1),
        (Behavior::ChangeAfterSign, 1),
    ] {
        let (backend, signer, pin) = fixture(behavior);
        let prepared = prepare_cage_receipt(rejected(), &context(), pin).test_unwrap();
        assert!(matches!(
            prepared.sign(&signer),
            Err(CageReceiptError::UntrustedSigner)
        ));
        assert_eq!(backend.calls.load(SeqCst), calls);
    }
}

#[test]
fn unavailable_signer_has_no_retry_or_fallback() {
    // The core wrapper reports a failed signing outcome as an invalid signature.
    let (backend, signer, pin) = fixture(Behavior::Unavailable);
    assert!(matches!(
        sign_cage_receipt(rejected(), &context(), &signer, &pin),
        Err(CageReceiptError::InvalidSignature)
    ));
    assert_eq!(backend.calls.load(SeqCst), 1);
    let (backend, signer, pin) = fixture(Behavior::NoEntropy);
    assert!(matches!(
        sign_cage_receipt(rejected(), &context(), &signer, &pin),
        Err(CageReceiptError::Chio(Error::EntropyUnavailable))
    ));
    assert_eq!(backend.calls.load(SeqCst), 1);
}

#[test]
fn a_valid_generic_signature_cannot_add_a_subject_or_replace_the_action_hash() {
    let (backend, signer, pin) = fixture(Behavior::Stable);
    let sign_variant = |edit: fn(&mut ChioReceiptBody)| {
        let mut prepared = prepare_cage_receipt(rejected(), &context(), pin.clone()).test_unwrap();
        edit(&mut prepared.body);
        let receipt =
            ChioReceipt::sign_with_handle(prepared.body, &signer, prepared.handle).test_unwrap();
        assert!(receipt.verify_signature(&pin).test_unwrap());
        verify_signed_cage_receipt_with_trusted_key(&receipt, &pin)
    };
    assert!(matches!(
        sign_variant(|body| body.subject = Some(body.signer)),
        Err(CageReceiptError::SemanticMismatch)
    ));
    assert!(matches!(
        sign_variant(|body| body.action.parameter_hash = "0".repeat(64)),
        Err(CageReceiptError::InvalidSignature)
    ));
    assert_eq!(backend.calls.load(SeqCst), 2);
}

#[test]
fn only_the_independently_pinned_unchanged_receipt_reaches_the_sink() {
    let (backend, signer, pin) = fixture(Behavior::Stable);
    let body = rejected();
    let receipt = sign_cage_receipt(body.clone(), &context(), &signer, &pin).test_unwrap();
    assert_eq!(backend.calls.load(SeqCst), 1);
    assert_eq!(receipt.signer, pin.id());
    assert!(receipt.subject.is_none());
    assert_eq!(
        verify_signed_cage_receipt_with_trusted_key(&receipt, &pin).test_unwrap(),
        body
    );

    let mut appended = 0;
    let mut append = |_: &ChioReceipt| {
        appended += 1;
        Ok::<(), ()>(())
    };
    let other = backend.other.public_key();
    assert!(matches!(
        persist_signed_cage_receipt_with_trusted_key(&receipt, &other, &mut append),
        Err(CageReceiptPersistenceError::Invalid(
            CageReceiptError::UntrustedSigner
        ))
    ));
    let mut tampered = receipt.clone();
    tampered.metadata = None;
    assert!(matches!(
        persist_signed_cage_receipt_with_trusted_key(&tampered, &pin, &mut append),
        Err(CageReceiptPersistenceError::Invalid(
            CageReceiptError::InvalidSignature
        ))
    ));
    persist_signed_cage_receipt_with_trusted_key(&receipt, &pin, &mut append).test_expect("append");
    assert_eq!(appended, 1);
}
