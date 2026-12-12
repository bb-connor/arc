use super::*;
use crate::crypto::{PublicKey, Signer, SigningMessage, SigningOutcome};
use crate::error::{Error, Result};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A signer that reports `inner` as its identity and then, per `fault`,
/// returns a faithful outcome or one that names or uses another key.
struct IdentitySigner {
    inner: Keypair,
    other: Keypair,
    fault: u8,
    calls: AtomicUsize,
}

impl Signer for IdentitySigner {
    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.inner.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut outcome = Signer::sign(&self.inner, message)?;
        match self.fault {
            0 => {}
            // Names another key over the inner key's signature.
            1 => outcome.public_key = self.other.public_key(),
            // A consistent outcome from another key.
            2 => outcome = Signer::sign(&self.other, message)?,
            // Another key's signature under the inner key.
            3 => outcome.signature = Signer::sign(&self.other, message)?.signature,
            _ => return Err(Error::InvalidSignature("unknown test fault".into())),
        }
        Ok(outcome)
    }
}

fn unsigned_json(receipt: &ChioReceipt) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(receipt)?;
    let removed = value
        .as_object_mut()
        .and_then(|object| object.remove("signature"));
    assert!(removed.is_some(), "receipt has no signature member");
    Ok(value)
}

#[test]
fn receipt_signing_pins_the_selected_key_through_the_atomic_result() -> Result<()> {
    let key = Keypair::generate();
    let signer = IdentitySigner {
        inner: key.clone(),
        other: Keypair::generate(),
        fault: 0,
        calls: AtomicUsize::new(0),
    };
    let body = make_receipt_body(&key);
    let expected = ChioReceipt::sign(body.clone(), &signer.inner)?;
    let receipt = ChioReceipt::sign(body, &signer)?;
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert!(receipt.verify_signature(&key.public_key())?);
    assert_eq!(unsigned_json(&receipt)?, unsigned_json(&expected)?);
    Ok(())
}

#[test]
fn receipt_rejects_mismatched_signer_before_invoking_the_backend() {
    let signer = IdentitySigner {
        inner: Keypair::generate(),
        other: Keypair::generate(),
        fault: 0,
        calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        ChioReceipt::sign(make_receipt_body(&signer.other), &signer),
        Err(Error::SignerKeyMismatch)
    ));
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn receipt_signing_rejects_each_mismatched_atomic_result() -> Result<()> {
    let key = Keypair::generate();
    for fault in 1..=3 {
        let signer = IdentitySigner {
            inner: key.clone(),
            other: Keypair::generate(),
            fault,
            calls: AtomicUsize::new(0),
        };
        assert!(
            matches!(
                ChioReceipt::sign(make_receipt_body(&key), &signer),
                Err(Error::InvalidSignature(_))
            ),
            "accepted atomic result fault {fault}"
        );
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}
