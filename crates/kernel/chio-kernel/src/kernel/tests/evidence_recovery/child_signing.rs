//! Exercise the real installed Receipt role and the independent recovery worker.
use super::*;
use crate::kernel::effect_obligation::recovery::PendingChildReceipt;
use crate::kernel::nested_flow_bridge::child_evidence_bytes;
use chio_core_types::crypto::{KeySet, RoleKeyResolver};
use std::collections::BTreeMap;

fn body(kernel: &ChioKernel, original: &RecoveryBinding) -> crate::ChildRequestReceiptBody {
    crate::ChildRequestReceiptBody {
        id: "child-rcpt-00000000-0000-0000-0000-000000000000".into(),
        timestamp: 0,
        session_id: SessionId::new(SESSION),
        parent_request_id: RequestId::new(PARENT_ID),
        request_id: RequestId::new("child-request"),
        operation_kind: OperationKind::ListRoots,
        terminal_state: OperationTerminalState::Incomplete {
            reason: "\0".repeat(512),
        },
        outcome_hash: chio_core::crypto::sha256_hex(b"observed child"),
        policy_hash: kernel.policy_hash().to_string(),
        metadata: Some(serde_json::json!({
            "outcome": "error", "message": "\0".repeat(512), "message_sha256": "a".repeat(64),
            "message_truncated": false
        })),
        kernel_key: original.key().clone(),
    }
}

#[test]
fn child_reserves_the_full_signed_wire_and_signs_only_once_after_its_start() {
    let signer = counting_signer();
    let (kernel, evidence, _) = fixture_with_backend(signer.clone());
    let snapshot = kernel.authority_snapshot();
    let body = body(&kernel, &evidence.original);
    let mut unsigned = body.clone();
    unsigned.timestamp = 9_007_199_254_740_991;
    let len = chio_core::canonical_json_bytes(&unsigned).unwrap().len();
    let bytes = child_evidence_bytes(len).unwrap();
    assert!(child_evidence_bytes(usize::MAX).is_err());
    let mut pending = PendingChildReceipt::for_test(&snapshot, body, 1_700_000_000_009).unwrap();
    let before = signer.calls.load(Ordering::SeqCst);
    assert!(pending.sign_reserved(&snapshot, 1_700_000_000_008).is_err());
    assert_eq!(signer.calls.load(Ordering::SeqCst), before);
    pending.sign_reserved(&snapshot, 1_700_000_000_010).unwrap();
    assert!(pending.sign_reserved(&snapshot, 1_700_000_000_011).is_err());
    let PendingChildReceipt::Signed(receipt) = pending else {
        panic!("missing signed child")
    };
    assert_eq!(signer.calls.load(Ordering::SeqCst), before + 1);
    evidence.original.verify_child(&receipt).unwrap();
    assert_eq!(receipt.timestamp, 1_700_000_000);
    let wire = chio_core::canonical_json_bytes(&receipt).unwrap().len();
    assert!(wire > len + 512);
    assert!(bytes >= wire + 512);
}

#[test]
fn queued_child_waits_for_the_original_slot_even_with_a_historical_key() {
    let signer = counting_signer();
    let other = counting_signer();
    let peers = RecoveryPeers::new();
    let (kernel, evidence, state, dispatch) = fixture_parts(signer.clone(), &peers);
    let body = body(&kernel, &evidence.original);
    let len = chio_core::canonical_json_bytes(&body).unwrap().len();
    let mut live = PendingChildReceipt::for_test(&dispatch.snapshot, body.clone(), 1).unwrap();
    let mut queued_body = body;
    queued_body.id.push('2');
    queued_body.request_id = RequestId::new("queued-child");
    let queued = PendingChildReceipt::for_test(&dispatch.snapshot, queued_body, 1).unwrap();
    let history = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([dispatch.pin.clone()]).unwrap(),
    )]);
    let roots = dispatch.snapshot.capability_trust_roots();
    let rotated = kernel
        .reload_authorities(
            &dispatch.snapshot,
            peers.with_receipt(other.clone()),
            &history,
            &KeySet::default(),
            roots,
        )
        .unwrap();
    assert!(rotated
        .resolve(AuthorityRole::Receipt, &dispatch.pin.id())
        .is_some());
    let before = signer.calls.load(Ordering::SeqCst);
    let replacement_calls = other.calls.load(Ordering::SeqCst);
    live.sign_reserved(&dispatch.snapshot, 1_700_000_000_000)
        .unwrap();
    let PendingChildReceipt::Signed(receipt) = live else {
        panic!("live child missing")
    };
    evidence.original.verify_child(&receipt).unwrap();
    assert_eq!(signer.calls.load(Ordering::SeqCst), before + 1);
    state.barrier_open.store(true, Ordering::SeqCst);
    let bytes = child_evidence_bytes(len + 32).unwrap();
    let slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(bytes).unwrap())
        .unwrap();
    slot.buffer(PendingPostEffectRecord {
        original: evidence.original,
        evidence: PendingPostEffectEvidence::ChildrenOnly,
        child_receipts: vec![queued],
        unknown_child: None,
    });
    let failed = kernel.await_post_effect_evidence();
    let calls_during_rotation = signer.calls.load(Ordering::SeqCst);
    let appends = state.child_append_calls.load(Ordering::SeqCst);
    kernel
        .reload_authorities(
            &rotated,
            Arc::clone(&dispatch.slots),
            &BTreeMap::new(),
            &KeySet::default(),
            roots,
        )
        .unwrap();
    wait_for_post_effect_evidence(&kernel);
    assert!(failed.is_err());
    assert_eq!(appends, 0);
    assert_eq!(calls_during_rotation, before + 1);
    assert_eq!(signer.calls.load(Ordering::SeqCst), before + 2);
    assert_eq!(other.calls.load(Ordering::SeqCst), replacement_calls);
    assert_eq!(state.child_append_calls.load(Ordering::SeqCst), 1);
    let retained = kernel.child_receipt_log();
    assert_eq!(retained.len(), 1);
    assert!(retained
        .get(0)
        .unwrap()
        .verify_signature(&dispatch.pin)
        .unwrap());
}
