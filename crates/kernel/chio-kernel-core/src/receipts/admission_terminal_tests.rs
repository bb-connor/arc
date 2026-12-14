//! Wrapper controls only. The host owns validation of the projection fields.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use chio_core_types::canonical::CanonicalBytes;
use chio_core_types::crypto::{
    verify_wrapped_bytes, AuthorityRole, Keypair, PublicKey, RoleSigner, Signer, SigningMessage,
    SigningOutcome,
};
use chio_core_types::receipt::body::CHIO_RECEIPT_SCHEMA;
use chio_core_types::{Error, Result};

use super::{ReceiptSigner, ReceiptSigningError};

// Keep the expected domains independent of the implementation constants.
const EXPECTED_SCHEMA: &str = "chio.signed-admission-terminal-projection.v1";
const CHANNEL_SCHEMA: &str = "chio.channel.terminal-outcome-commitment.v1";

fn projection(operation: &str) -> CanonicalBytes {
    CanonicalBytes::from_serializable(&serde_json::json!({
        "schema": EXPECTED_SCHEMA,
        "operation_id": operation,
    }))
    .unwrap()
}

enum Behavior {
    Honest,
    Unreadable,
    Rotate,
    ForeignOutcome,
    DifferentBody,
    DifferentSchema,
}

struct Probe {
    selected: Keypair,
    replacement: Keypair,
    behavior: Behavior,
    reads: AtomicUsize,
    calls: AtomicUsize,
}

impl Probe {
    fn new(behavior: Behavior) -> Arc<Self> {
        Arc::new(Self {
            selected: Keypair::generate(),
            replacement: Keypair::generate(),
            behavior,
            reads: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        })
    }
}

impl Signer for Probe {
    fn public_key(&self) -> Result<PublicKey> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        match self.behavior {
            Behavior::Unreadable => Err(Error::SigningFailed("unavailable".into())),
            Behavior::Rotate if self.calls.load(Ordering::Relaxed) != 0 => {
                Ok(self.replacement.public_key())
            }
            _ => Ok(self.selected.public_key()),
        }
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let signature = match self.behavior {
            Behavior::Rotate | Behavior::ForeignOutcome => {
                return Signer::sign(&self.replacement, message);
            }
            Behavior::DifferentBody => self
                .selected
                .sign_wrapped(EXPECTED_SCHEMA, &projection("other"))?,
            Behavior::DifferentSchema => self
                .selected
                .sign_wrapped(CHIO_RECEIPT_SCHEMA, &projection("original"))?,
            _ => return Signer::sign(&self.selected, message),
        };
        Ok(SigningOutcome {
            public_key: self.selected.public_key(),
            signature,
        })
    }
}

fn issue(probe: &Arc<Probe>) -> core::result::Result<SigningOutcome, ReceiptSigningError> {
    let role = RoleSigner::new(AuthorityRole::Receipt, probe.clone());
    ReceiptSigner::new(&role)?.sign_admission_terminal_projection(&projection("original"))
}

#[test]
fn admission_terminal_projection_binds_exact_body_and_schema() {
    let probe = Probe::new(Behavior::Honest);
    let pinned = probe.selected.public_key();
    let outcome = issue(&probe).unwrap();
    assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
    assert_eq!(outcome.public_key, pinned);
    let check = |schema: &str, operation: &str| {
        verify_wrapped_bytes(&pinned, schema, &projection(operation), &outcome.signature)
    };
    check(EXPECTED_SCHEMA, "original").unwrap();
    assert!(matches!(
        check(EXPECTED_SCHEMA, "other"),
        Err(Error::SignatureRejected)
    ));
    assert!(matches!(
        check(CHIO_RECEIPT_SCHEMA, "original"),
        Err(Error::SignatureRejected)
    ));
}

#[test]
fn admission_terminal_projection_refuses_wrong_role_before_key_read() {
    let probe = Probe::new(Behavior::Honest);
    let role = RoleSigner::new(AuthorityRole::Dispatch, probe.clone());
    assert_eq!(
        ReceiptSigner::new(&role).unwrap_err(),
        ReceiptSigningError::RoleMismatch {
            role: AuthorityRole::Dispatch
        }
    );
    assert_eq!(probe.reads.load(Ordering::Relaxed), 0);
    assert_eq!(probe.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn admission_terminal_projection_refuses_unreadable_key_before_signing() {
    let probe = Probe::new(Behavior::Unreadable);
    assert!(matches!(
        issue(&probe),
        Err(ReceiptSigningError::SigningFailed(_))
    ));
    assert_eq!(probe.reads.load(Ordering::Relaxed), 1);
    assert_eq!(probe.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn admission_terminal_projection_refuses_valid_outcome_after_key_rotation() {
    // The backend's post-sign key read agrees with the replacement signature.
    // Only the method's pre-sign pin distinguishes this from an honest result.
    let probe = Probe::new(Behavior::Rotate);
    assert_eq!(issue(&probe), Err(ReceiptSigningError::SignerKeyMismatch));
    assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn admission_terminal_projection_preserves_foreign_outcome_error() {
    let probe = Probe::new(Behavior::ForeignOutcome);
    assert_eq!(issue(&probe), Err(ReceiptSigningError::SignerKeyMismatch));
    assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn admission_terminal_projection_refuses_signatures_over_other_wrappers() {
    for behavior in [Behavior::DifferentBody, Behavior::DifferentSchema] {
        let probe = Probe::new(behavior);
        assert!(matches!(
            issue(&probe),
            Err(ReceiptSigningError::SigningFailed(_))
        ));
        assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn terminal_projection_and_channel_commitment_reject_each_others_signatures() {
    let probe = Probe::new(Behavior::Honest);
    let pinned = probe.selected.public_key();
    let role = RoleSigner::new(AuthorityRole::Receipt, probe.clone());
    let signer = ReceiptSigner::new(&role).unwrap();
    // Hold both the key and canonical bytes constant to isolate the domain.
    let body =
        CanonicalBytes::from_serializable(&serde_json::json!({"operation_id":"same"})).unwrap();
    let projection = signer.sign_admission_terminal_projection(&body).unwrap();
    let commitment = signer
        .sign_channel_terminal_outcome_commitment(&body)
        .unwrap();
    assert_eq!(probe.calls.load(Ordering::Relaxed), 2);
    for (outcome, intended, other) in [
        (projection, EXPECTED_SCHEMA, CHANNEL_SCHEMA),
        (commitment, CHANNEL_SCHEMA, EXPECTED_SCHEMA),
    ] {
        assert_eq!(outcome.public_key, pinned);
        verify_wrapped_bytes(&pinned, intended, &body, &outcome.signature).unwrap();
        assert!(matches!(
            verify_wrapped_bytes(&pinned, other, &body, &outcome.signature),
            Err(Error::SignatureRejected)
        ));
    }
}

#[test]
fn channel_terminal_outcome_commitment_refuses_valid_outcome_after_key_rotation() {
    let probe = Probe::new(Behavior::Rotate);
    let role = RoleSigner::new(AuthorityRole::Receipt, probe.clone());
    let signer = ReceiptSigner::new(&role).unwrap();
    let body = CanonicalBytes::from_serializable(&serde_json::json!({
        "schema": CHANNEL_SCHEMA,
        "operation_id": "original",
    }))
    .unwrap();
    assert_eq!(
        signer.sign_channel_terminal_outcome_commitment(&body),
        Err(ReceiptSigningError::SignerKeyMismatch)
    );
    assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
}
