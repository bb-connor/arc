use super::*;
use chio_core::crypto::{
    AuthorityRole, Keypair, PublicKey, RoleSigner, Signer, SigningMessage, SigningOutcome,
};
use chio_security_types::ports::PortErrorKind;
use chio_test_support::prelude::*;
use std::sync::atomic::AtomicUsize;

struct PublicationSigner {
    control: Arc<Mutex<ProductionRuntimeLeaseControl>>,
    current: Mutex<Option<PublicKey>>,
    close_on_read: AtomicBool,
    signatures: AtomicUsize,
}

impl Signer for PublicationSigner {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        // The signer may block. Runtime close must still be able to take this lock.
        let mut control = self.control.try_lock().test_unwrap();
        if self.close_on_read.load(Ordering::SeqCst) {
            control.phase = ProductionRuntimeAdmissionPhase::Closed;
        }
        self.current
            .lock()
            .test_unwrap()
            .clone()
            .ok_or_else(|| chio_core::Error::SigningFailed("host signer offline".into()))
    }

    fn sign(&self, _: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        Err(chio_core::Error::SigningFailed(
            "readiness cannot sign".into(),
        ))
    }
}

fn enrolled() -> (SecurityReceiptAuthority, Arc<PublicationSigner>) {
    let backend = Arc::new(PublicationSigner {
        control: Arc::new(Mutex::new(ProductionRuntimeLeaseControl {
            phase: ProductionRuntimeAdmissionPhase::Reconciled,
            consumer_leases: 0,
        })),
        current: Mutex::new(Some(Keypair::from_seed(&[81; 32]).public_key())),
        close_on_read: AtomicBool::new(false),
        signatures: AtomicUsize::new(0),
    });
    let signer = Arc::new(RoleSigner::new(AuthorityRole::Receipt, backend.clone()));
    let trusted = Keypair::from_seed(&[81; 32]).public_key();
    (
        SecurityReceiptAuthority::new(signer, trusted).test_unwrap(),
        backend,
    )
}

#[test]
fn signer_change_between_preflight_and_publication_keeps_admission_closed() {
    let (authority, backend) = enrolled();
    let expected = Keypair::from_seed(&[81; 32]).public_key();
    for current in [Some(Keypair::from_seed(&[82; 32]).public_key()), None] {
        *backend.current.lock().test_unwrap() = Some(expected.clone());
        authority.check_ready().test_unwrap();
        *backend.current.lock().test_unwrap() = current;
        assert!(matches!(
            ProductionRuntimeLeaseControl::lock_for_publication(&backend.control, &authority),
            Err(ResponseWorkerTickError::Port(error)) if error.kind() == PortErrorKind::Unavailable
        ));
        assert!(matches!(
            backend.control.lock().test_unwrap().phase,
            ProductionRuntimeAdmissionPhase::Reconciled
        ));
        assert_eq!(authority.pinned(), &expected);
    }
    *backend.current.lock().test_unwrap() = Some(expected);
    drop(
        ProductionRuntimeLeaseControl::lock_for_publication(&backend.control, &authority)
            .test_unwrap(),
    );
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);
}

#[test]
fn publication_rechecks_admission_after_the_signer_returns() {
    let (authority, backend) = enrolled();
    backend.close_on_read.store(true, Ordering::SeqCst);
    assert!(matches!(
        ProductionRuntimeLeaseControl::lock_for_publication(&backend.control, &authority),
        Err(ResponseWorkerTickError::RuntimeAdmissionClosed)
    ));
    assert!(matches!(
        backend.control.lock().test_unwrap().phase,
        ProductionRuntimeAdmissionPhase::Closed
    ));
    assert_eq!(backend.signatures.load(Ordering::SeqCst), 0);
}
