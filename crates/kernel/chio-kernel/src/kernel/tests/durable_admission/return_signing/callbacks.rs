//! Exercise the installed Receipt slot across unlocked signing callbacks.

use super::*;
use crate::admission_operation::AdmissionMutationSequencer;
use chio_core_types::crypto::{Signer, SigningMessage, SigningOutcome};
use std::sync::{mpsc, Mutex};

#[derive(Clone, Copy)]
enum Mode {
    Reenter,
    Panic,
    Replace,
    Expire,
}

struct SigningProbe {
    inner: Keypair,
    replacement: Keypair,
    sequencer: AdmissionMutationSequencer,
    mode: Mode,
    calls: AtomicUsize,
    entered: AtomicUsize,
    advanced_clock: Mutex<Option<chio_test_support::clock::ClockScope>>,
}

impl Signer for SigningProbe {
    fn public_key(&self) -> chio_core::error::Result<PublicKey> {
        Signer::public_key(&self.inner)
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let sequencer = self.sequencer.clone();
        let (send, receive) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let acquired = sequencer.lock().is_ok();
            let _ = send.send(acquired);
        });
        let acquired = receive
            .recv_timeout(Duration::from_secs(2))
            .map_err(|error| chio_core::Error::InvalidSignature(error.to_string()))?;
        worker
            .join()
            .map_err(|_| chio_core::Error::InvalidSignature("probe worker panicked".into()))?;
        assert!(acquired, "signer callback inherited a poisoned sequencer");
        self.entered.fetch_add(1, Ordering::SeqCst);
        let sign_pinned = || {
            let outcome = self.inner.sign(message)?;
            chio_core::crypto::ensure_pinned_signer(&outcome.public_key, &self.inner.public_key())?;
            Ok(outcome)
        };
        match self.mode {
            Mode::Reenter => sign_pinned(),
            Mode::Panic => panic!("signer fault after unlocked callback"),
            // Deliberately violate the backend contract with a valid signature
            // from another key. The core must independently reject the result.
            Mode::Replace => self.replacement.sign(message),
            Mode::Expire => {
                let advanced =
                    chio_test_support::clock::scope_unix_secs(current_unix_timestamp() + 61);
                *self
                    .advanced_clock
                    .lock()
                    .map_err(|_| chio_core::Error::InvalidSignature("clock lock".into()))? =
                    Some(advanced);
                sign_pinned()
            }
        }
    }
}

fn signing_callback(mode: Mode) -> TestResult {
    let sequencer = AdmissionMutationSequencer::for_fence(&admission_test_fence())?;
    let probe = Arc::new(SigningProbe {
        inner: make_keypair(),
        replacement: make_keypair(),
        sequencer: sequencer.clone(),
        mode,
        calls: AtomicUsize::new(0),
        entered: AtomicUsize::new(0),
        advanced_clock: Mutex::new(None),
    });
    let (fixture, _) = replay::rotating_fixture_with_signer("signing-callback", probe.clone())?;
    let RecoveryFixture {
        kernel,
        request,
        store,
        calls,
        original,
    } = &fixture;
    assert_eq!(
        original.receipt.as_bytes(),
        probe.inner.public_key().as_bytes()
    );
    // Finalize on this thread so the injected clock scope is restored here too.
    let (mut admission, returned) = recorded_return(&fixture, || Ok(()))?;
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
    let receipts = kernel.receipt_log().len();
    let result = kernel.finalize_durable_tool_return_with_security_release(
        &original.snapshot,
        &original.verified,
        &mut admission,
        request,
        &returned,
        None,
    );
    drop(
        probe
            .advanced_clock
            .lock()
            .map_err(|_| "clock lock")?
            .take(),
    );
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe.entered.load(Ordering::SeqCst), 1);
    drop(sequencer.lock()?);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    match mode {
        Mode::Reenter => {
            let response = result?;
            assert_eq!(response.verdict, Verdict::Allow);
            assert_eq!(response.receipt.signer, original.receipt.id());
            assert!(response
                .receipt
                .verify_signature_for_subject(&original.receipt, &original.subject.id())?);
            assert_eq!(
                store.operation().state(),
                AdmissionOperationState::Completed
            );
        }
        Mode::Panic | Mode::Replace | Mode::Expire => {
            assert_eq!(kernel.receipt_log().len(), receipts);
            assert!(result.is_err(), "callback fault published a receipt");
            if matches!(mode, Mode::Expire) {
                let error = result.as_ref().err().ok_or("expired finalization lease")?;
                assert_eq!(error.report().code, "CHIO-KERNEL-DURABLE-ADMISSION");
                let KernelError::AdmissionRecovery(retained) = error else {
                    return Err("expected the original typed expiry error".into());
                };
                let source = std::error::Error::source(error).ok_or("original expiry cause")?;
                let cause = source
                    .downcast_ref::<Box<crate::admission_operation::AdmissionRecoveryError>>()
                    .ok_or("original boxed expiry cause")?;
                assert!(std::ptr::eq(cause, retained));
                assert!(std::error::Error::source(cause).is_none());
                assert!(matches!(
                    cause.as_ref(),
                    crate::admission_operation::AdmissionRecoveryError::Store(
                        AdmissionOperationStoreError::Fenced
                    )
                ));
            } else {
                assert!(
                    matches!(result, Err(KernelError::ReceiptSigningFailed(_))),
                    "signing failure must be contained: {result:?}"
                );
            }
            assert_eq!(
                store.operation().state(),
                AdmissionOperationState::Finalizing
            );
            assert!(store
                .state
                .lock()
                .map_err(|_| "state lock")?
                .receipt
                .is_none());
        }
    }
    Ok(())
}

#[test]
fn signer_can_reenter_without_holding_the_mutation_sequencer() -> TestResult {
    signing_callback(Mode::Reenter)
}

#[test]
fn signer_panic_preserves_finalizing_without_poisoning_the_sequencer() -> TestResult {
    signing_callback(Mode::Panic)
}

#[test]
fn signer_identity_substitution_cannot_publish_a_terminal() -> TestResult {
    signing_callback(Mode::Replace)
}

#[test]
fn signer_callback_cannot_extend_the_original_finalization_lease() -> TestResult {
    signing_callback(Mode::Expire)
}
