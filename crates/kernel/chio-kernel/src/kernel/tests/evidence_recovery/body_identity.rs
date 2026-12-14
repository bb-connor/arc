//! Recovery distinguishes the identity of an append from a commitment to
//! one stored envelope. Both signatures must verify under the original key.
use super::*;
use crate::kernel::effect_obligation::recovery::PendingChildReceipt;
use chio_core::receipt::{child_receipt_body_ref, receipt_body_ref};

fn digest(receipt: &ChioReceipt) -> String {
    chio_core::crypto::sha256_hex(&chio_core::canonical_json_bytes(receipt).unwrap())
}

#[test]
fn unknown_append_accepts_another_valid_signature_only_with_its_own_commitment() {
    let backend = Arc::new(make_keypair());
    let (kernel, evidence, state) = fixture_with_backend(backend.clone());
    let signer = RoleSigner::new(AuthorityRole::Receipt, backend);
    let mut body = evidence.receipt.body();
    body.id = body.metadata.as_ref().unwrap()[CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY]
        .as_str()
        .unwrap()
        .to_string();
    let stored = ChioReceipt::sign_with_handle(
        body,
        &signer,
        ReceiptSigningHandle::from_content(&serde_json::Value::Null).unwrap(),
    )
    .unwrap();
    evidence.original.verify_receipt(&stored).unwrap();
    assert_ne!(stored.signature, evidence.receipt.signature);
    assert_eq!(
        receipt_body_ref(&stored).unwrap(),
        receipt_body_ref(&evidence.receipt).unwrap()
    );
    assert_ne!(digest(&stored), digest(&evidence.receipt));
    retain(&kernel, evidence);
    wait_until(|| state.append_calls.load(Ordering::SeqCst) == 1);
    state.receipts.lock().unwrap()[0] = stored.clone();
    state.barrier_open.store(true, Ordering::SeqCst);
    // One failed readback has completed before the second starts.
    wait_until(|| state.commitment_read_calls.load(Ordering::SeqCst) >= 2);
    assert!(kernel.receipt_log().is_empty());
    assert!(kernel.ensure_post_effect_evidence_latch_clear().is_err());
    state.commitments.lock().unwrap()[0].receipt_sha256 = digest(&stored);
    wait_for_post_effect_evidence(&kernel);
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(kernel.receipt_log().len(), 1);
    assert_eq!(
        kernel.receipt_log().get(0).unwrap().signature,
        stored.signature
    );
}

fn child(signer: &RoleSigner, original: &RecoveryBinding, policy: &str) -> ChildRequestReceipt {
    ChildRequestReceipt::sign(
        crate::ChildRequestReceiptBody {
            id: "child-identity".into(),
            timestamp: 1_700_000_000,
            session_id: SessionId::new(SESSION),
            parent_request_id: RequestId::new(PARENT_ID),
            request_id: RequestId::new("child-request"),
            operation_kind: OperationKind::CreateMessage,
            terminal_state: OperationTerminalState::Completed,
            outcome_hash: chio_core::crypto::sha256_hex(b"observed outcome"),
            policy_hash: policy.to_string(),
            metadata: None,
            kernel_key: original.key().clone(),
        },
        signer,
    )
    .unwrap()
}

#[test]
fn child_readback_refuses_foreign_lineage_bad_signature_and_changed_body_then_recovers_once() {
    let backend = Arc::new(make_keypair());
    let (kernel, evidence, state) = fixture_with_backend(backend.clone());
    let signer = RoleSigner::new(AuthorityRole::Receipt, backend);
    let original = evidence.original;
    let submitted = child(&signer, &original, kernel.policy_hash());
    let stored = ChildRequestReceipt::sign(submitted.body(), &signer).unwrap();
    assert_ne!(submitted.signature, stored.signature);
    let expected = child_receipt_body_ref(&submitted).unwrap();
    assert_eq!(child_receipt_body_ref(&stored).unwrap(), expected);
    original.verify_child(&submitted).unwrap();
    original.verify_child(&stored).unwrap();
    let mut other = submitted.body();
    other.session_id = SessionId::new("other-session");
    let other_session = ChildRequestReceipt::sign(other, &signer).unwrap();
    assert!(original.verify_child(&other_session).is_err());
    let mut other = submitted.body();
    other.parent_request_id = RequestId::new("other-parent");
    let other_parent = ChildRequestReceipt::sign(other, &signer).unwrap();
    assert!(original.verify_child(&other_parent).is_err());
    let mut other = submitted.body();
    other.outcome_hash = chio_core::crypto::sha256_hex(b"unrelated outcome");
    let changed = ChildRequestReceipt::sign(other, &signer).unwrap();
    original.verify_child(&changed).unwrap();
    assert_ne!(child_receipt_body_ref(&changed).unwrap(), expected);
    let mut bad = stored.clone();
    bad.signature = changed.signature.clone();
    assert_eq!(child_receipt_body_ref(&bad).unwrap(), expected);
    assert!(original.verify_child(&bad).is_err());

    let bytes = chio_core::canonical_json_bytes(&submitted).unwrap().len();
    let slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(bytes).unwrap())
        .unwrap();
    slot.buffer(PendingPostEffectRecord {
        original,
        evidence: PendingPostEffectEvidence::ChildrenOnly,
        child_receipts: vec![PendingChildReceipt::Signed(submitted)],
        unknown_child: None,
    });
    wait_until(|| state.child_append_calls.load(Ordering::SeqCst) == 1);
    for rejected in [bad, changed] {
        state.children.lock().unwrap()[0] = rejected;
        let previous = state.child_read_calls.load(Ordering::SeqCst);
        state.barrier_open.store(true, Ordering::SeqCst);
        wait_until(|| state.child_read_calls.load(Ordering::SeqCst) >= previous + 2);
        assert!(kernel.child_receipt_log().is_empty());
        assert!(kernel.ensure_post_effect_evidence_latch_clear().is_err());
    }
    state.children.lock().unwrap()[0] = stored.clone();
    wait_for_post_effect_evidence(&kernel);
    assert_eq!(state.child_append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(kernel.child_receipt_log().len(), 1);
    assert_eq!(
        kernel.child_receipt_log().get(0).unwrap().signature,
        stored.signature
    );
    assert!(kernel.receipt_log().is_empty());
}
