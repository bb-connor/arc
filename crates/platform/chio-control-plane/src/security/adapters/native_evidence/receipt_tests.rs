use super::*;
use chio_core::crypto::{Keypair, RoleSigner, Signer, SigningMessage, SigningOutcome};
use chio_security_types::ports::PortErrorKind;
use chio_test_support::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn request() -> ReceiptAppendRequest {
    let body: ActiveDefenseReceiptBody = serde_json::from_value(json!({
        "kind": "flow_denial",
        "body": {
            "header": {
                "schema_version": 1,
                "occurred_at_unix_ms": 1_700_000_000_123_u64,
                "tenant_id": "tenant-example",
                "transition_id": "transition-one",
                "prior_receipt_ids": ["prior-one"]
            },
            "policy": {
                "policy_version": "policy-v1",
                "policy_hash": vec![1_u8; 32]
            },
            "request_hash": vec![2_u8; 32],
            "source_label_hash": vec![3_u8; 32],
            "destination_label_hash": vec![4_u8; 32],
            "guard_evidence_hash": vec![5_u8; 32],
            "denial_code": "flow.clearance_denied",
            "event_id": "event-one"
        }
    }))
    .test_unwrap();
    active_defense_append_request(&body).test_unwrap()
}

struct CountingSigner {
    key: Keypair,
    sign_count: AtomicUsize,
    substitute: AtomicBool,
    unavailable: AtomicBool,
}

impl Signer for CountingSigner {
    fn public_key(&self) -> Result<PublicKey, chio_core::Error> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(chio_core::Error::SigningFailed("offline".into()));
        }
        Ok(self.key.public_key())
    }

    fn sign(&self, message: SigningMessage<'_>) -> Result<SigningOutcome, chio_core::Error> {
        self.sign_count.fetch_add(1, Ordering::SeqCst);
        let mut outcome = self.key.sign(message)?;
        if self.substitute.load(Ordering::SeqCst) {
            outcome.signature = Keypair::from_seed(&[95; 32]).sign(message)?.signature;
        }
        Ok(outcome)
    }
}

fn authority(seed: u8) -> (Arc<SecurityReceiptAuthority>, Arc<CountingSigner>) {
    let pin = Keypair::from_seed(&[seed; 32]).public_key();
    let backend = Arc::new(CountingSigner {
        key: Keypair::from_seed(&[seed; 32]),
        sign_count: AtomicUsize::new(0),
        substitute: AtomicBool::new(false),
        unavailable: AtomicBool::new(false),
    });
    let signer = Arc::new(RoleSigner::new(AuthorityRole::Receipt, backend.clone()));
    let authority = SecurityReceiptAuthority::new(signer, pin).test_unwrap();
    (Arc::new(authority), backend)
}

#[derive(Default)]
struct EvidenceStore {
    record: Mutex<Option<ChioReceipt>>,
    readiness_calls: AtomicUsize,
    appends: AtomicUsize,
    fail_after_write: bool,
    changed_return: Option<ChioReceipt>,
    changed_record: Option<ChioReceipt>,
}

impl IndexedSecurityEvidenceStore for EvidenceStore {
    fn ensure_indexed_security_evidence_ready(&self) -> Result<(), ReceiptStoreError> {
        self.readiness_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn append_indexed_security_evidence(
        &self,
        _: &OpaqueReceiptRef,
        receipt: &ChioReceipt,
    ) -> Result<ChioReceipt, ReceiptStoreError> {
        self.appends.fetch_add(1, Ordering::SeqCst);
        *self.record.lock().test_unwrap() =
            Some(self.changed_record.as_ref().unwrap_or(receipt).clone());
        if self.fail_after_write {
            return Err(ReceiptStoreError::OutcomeUnknown(
                "lost acknowledgment".into(),
            ));
        }
        Ok(self.changed_return.as_ref().unwrap_or(receipt).clone())
    }

    fn load_indexed_security_evidence(
        &self,
        _: &OpaqueReceiptRef,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        Ok(self.record.lock().test_unwrap().clone())
    }
}

#[test]
fn proof_readiness_requires_the_executor_pin_before_index_callbacks() {
    let store = Arc::new(EvidenceStore::default());
    let (signer, backend) = authority(78);
    let sink = NativeSecurityReceiptSink::new(store.clone(), signer);
    let other = Keypair::from_seed(&[79; 32]).public_key();
    assert!(matches!(
        sink.ensure_active_response_receipt_proofs_ready(&other),
        Err(ActiveResponseExecutorError::NotReady(_))
    ));
    assert_eq!(store.readiness_calls.load(Ordering::SeqCst), 0);

    // The executor supplies its own pin. Historical proof readiness needs
    // only the enrolled key and the evidence index, even during a signer outage.
    let executor = Keypair::from_seed(&[78; 32]).public_key();
    backend.unavailable.store(true, Ordering::SeqCst);
    sink.ensure_active_response_receipt_proofs_ready(&executor)
        .test_unwrap();
    assert_eq!(store.readiness_calls.load(Ordering::SeqCst), 1);
    assert!(sink.ensure_receipts_ready().is_err());
    assert_eq!(backend.sign_count.load(Ordering::SeqCst), 0);
    assert_eq!(store.appends.load(Ordering::SeqCst), 0);
}

#[test]
fn readiness_and_retry_never_sign_or_replace_durable_evidence() {
    for fail_after_write in [false, true] {
        let store = Arc::new(EvidenceStore {
            fail_after_write,
            ..Default::default()
        });
        let (signer, backend) = authority(71);
        let sink = NativeSecurityReceiptSink::new(store.clone(), signer.clone());
        sink.ensure_receipts_ready().test_unwrap();
        assert_eq!(backend.sign_count.load(Ordering::SeqCst), 0);
        let request = request();
        let first = sink.sign_and_append(&request);
        if fail_after_write {
            assert!(matches!(first, Err(error) if error.kind() == PortErrorKind::Unavailable));
        } else {
            assert_eq!(first.test_unwrap(), request.evidence_id);
        }
        let stored = store.record.lock().test_unwrap().clone().test_unwrap();
        assert!(stored.verify_signature(signer.pinned()).test_unwrap());
        assert!(stored.subject.is_none());
        let bytes = canonical_json_bytes(&stored).test_unwrap();
        backend.unavailable.store(true, Ordering::SeqCst);
        assert!(sink.ensure_receipts_ready().is_err());
        assert_eq!(
            sink.sign_and_append(&request).test_unwrap(),
            request.evidence_id
        );
        let exact = sink
            .load_exact(&request.evidence_id)
            .test_unwrap()
            .test_unwrap();
        assert_eq!(exact.receipt, request);
        assert_eq!(
            exact.durable_record_hash.as_bytes(),
            chio_core::sha256(&bytes).as_bytes()
        );
        let proof = sink
            .load_signed_active_response_receipt(&request.evidence_id)
            .test_unwrap()
            .test_unwrap();
        assert_eq!(canonical_json_bytes(&proof).test_unwrap(), bytes);
        let mut different = request;
        different.occurred_at_unix_ms += 1;
        assert!(
            matches!(sink.sign_and_append(&different), Err(error) if error.kind() == PortErrorKind::Conflict)
        );
        assert_eq!(store.appends.load(Ordering::SeqCst), 1);
        assert_eq!(backend.sign_count.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn invalid_post_sign_result_cannot_reach_append() {
    let (signer, backend) = authority(72);
    let store = Arc::new(EvidenceStore::default());
    let sink = NativeSecurityReceiptSink::new(store.clone(), signer);
    backend.substitute.store(true, Ordering::SeqCst);
    assert!(sink.sign_and_append(&request()).is_err());
    assert_eq!(backend.sign_count.load(Ordering::SeqCst), 1);
    assert_eq!(store.appends.load(Ordering::SeqCst), 0);
}

#[test]
fn valid_resigning_of_the_same_body_cannot_replace_the_append_envelope() {
    let signer = crate::test_keys::security_receipt_authority(73).unwrap_or_else(|error| panic!("test key fixture: {error}"));
    let request = request();
    let body = NativeSecurityReceiptSink::validate_request(&request).test_unwrap();
    let draft = NativeSecurityReceiptSink::expected_system_receipt(&body, signer.pinned().id())
        .test_unwrap();
    let replacement = signer.sign_system_receipt(draft).test_unwrap();
    for change_return in [true, false] {
        let store = Arc::new(EvidenceStore {
            changed_return: change_return.then(|| replacement.clone()),
            changed_record: (!change_return).then(|| replacement.clone()),
            ..Default::default()
        });
        let sink = NativeSecurityReceiptSink::new(store.clone(), signer.clone());
        assert!(
            matches!(sink.sign_and_append(&request), Err(error) if error.kind() == PortErrorKind::IntegrityFailure)
        );
        assert_eq!(store.appends.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn wrong_signature_on_an_otherwise_exact_record_is_not_a_proof() {
    let request = request();
    let signer = crate::test_keys::security_receipt_authority(77).unwrap_or_else(|error| panic!("test key fixture: {error}"));
    let body = NativeSecurityReceiptSink::validate_request(&request).test_unwrap();
    let draft = NativeSecurityReceiptSink::expected_system_receipt(&body, signer.pinned().id())
        .test_unwrap();
    let mut signed = signer.sign_system_receipt(draft.clone()).test_unwrap();
    let mut changed = draft;
    changed.policy_hash = hex::encode([5; 32]);
    let key = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[77; 32])),
    );
    signed.signature = ChioReceipt::sign(changed, &key).test_unwrap().signature;
    let store = Arc::new(EvidenceStore {
        record: Mutex::new(Some(signed)),
        ..Default::default()
    });
    let sink = NativeSecurityReceiptSink::new(store.clone(), signer);
    assert!(sink
        .load_signed_active_response_receipt(&request.evidence_id)
        .is_err());
    assert!(sink.load_exact(&request.evidence_id).is_err());
    assert!(sink.sign_and_append(&request).is_err());
    assert_eq!(store.appends.load(Ordering::SeqCst), 0);
}

#[test]
fn retained_proofs_reject_untrusted_keys_subjects_and_changed_metadata() {
    let signer = crate::test_keys::security_receipt_authority(74).unwrap_or_else(|error| panic!("test key fixture: {error}"));
    let request = request();
    let body = NativeSecurityReceiptSink::validate_request(&request).test_unwrap();
    let draft = NativeSecurityReceiptSink::expected_system_receipt(&body, signer.pinned().id())
        .test_unwrap();
    let key = RoleSigner::new(
        AuthorityRole::Receipt,
        Arc::new(Keypair::from_seed(&[74; 32])),
    );
    let valid = ChioReceipt::sign(draft.clone(), &key).test_unwrap();
    let pins = [signer.pinned().clone(), signer.pinned().clone()];
    assert!(verify_native_security_receipt(&request.evidence_id, &body, &valid, &pins).is_err());
    let mut subject = draft.clone();
    subject.subject = Some(Keypair::from_seed(&[76; 32]).public_key().id());
    let mut extra = draft;
    extra.metadata.as_mut().test_unwrap()["extra"] = json!("unbound");
    let cases = [
        (crate::test_keys::security_receipt_authority(75).unwrap_or_else(|error| panic!("test key fixture: {error}")), valid),
        (
            signer.clone(),
            ChioReceipt::sign(subject, &key).test_unwrap(),
        ),
        (signer, ChioReceipt::sign(extra, &key).test_unwrap()),
    ];
    for (authority, receipt) in cases {
        assert!(receipt.verify_signature(&pins[0]).test_unwrap());
        let store = Arc::new(EvidenceStore {
            record: Mutex::new(Some(receipt)),
            ..Default::default()
        });
        let sink = NativeSecurityReceiptSink::new(store.clone(), authority);
        assert!(sink
            .load_signed_active_response_receipt(&request.evidence_id)
            .is_err());
        assert!(sink.load_exact(&request.evidence_id).is_err());
        assert!(sink.sign_and_append(&request).is_err());
        assert_eq!(store.appends.load(Ordering::SeqCst), 0);
    }
}
