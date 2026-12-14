//! Settlement observer byte-identity integration test.
//!
//! Drives ten finalized receipts through the kernel settlement observer
//! slot and checks the following invariants.
//!
//! 1. Every observation invokes the registered hook exactly once.
//! 2. All ten outcomes are `Accepted` (none retryable, none permanent,
//!    none skipped because each receipt carries a non-zero price).
//! 3. Observing the same finalized receipt with and without the hook
//!    preserves every byte of its canonical signed envelope.
//! 4. The hook receives observations whose `(finalized_at, receipt_id)`
//!    keys match the kernel's input order, demonstrating the
//!    deterministic ordering documented on the trait.
//! 5. Two independent signatures over matching inputs verify under the
//!    preselected Receipt key and bind the same canonical signing body
//!    and receipt id. Hedged signatures may differ.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::{sha256_hex, AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_core::receipt::{
    body::chio_receipt_id, body::ChioReceipt, body::ChioReceiptBody, decision::Decision,
    decision::ToolCallAction, kinds::TrustLevel, metadata::GuardEvidence,
    signing::ChioReceiptSigningBody,
};
use chio_kernel::settlement_observer::{
    self, SettlementObserverStatus, SETTLEMENT_OBSERVER_STATUS_SCHEMA,
};
use chio_kernel_core::{sign_receipt, ReceiptSigner};
use chio_settle::{SettlementHook, SettlementHookError, SettlementObservation, SettlementOutcome};

/// Hook that records every observation it sees and always accepts.
struct RecordingHook {
    observations: Mutex<Vec<SettlementObservation>>,
}

impl RecordingHook {
    fn new() -> Self {
        Self {
            observations: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<SettlementObservation> {
        self.observations
            .lock()
            .expect("recording hook lock")
            .clone()
    }
}

impl SettlementHook for RecordingHook {
    fn observe(
        &self,
        observation: &SettlementObservation,
        _idempotency_key: &chio_settle::SettlementIdempotencyKey,
    ) -> Result<SettlementOutcome, SettlementHookError> {
        self.observations
            .lock()
            .expect("recording hook lock")
            .push(observation.clone());
        Ok(SettlementOutcome::accepted(format!(
            "ts-{}",
            observation.receipt_id
        )))
    }
}

fn receipt_slot() -> (RoleSigner, PublicKey) {
    let key = Keypair::generate();
    let pin = key.public_key();
    (RoleSigner::new(AuthorityRole::Receipt, Arc::new(key)), pin)
}

/// This observer fixture has no capability admission or authenticated subject.
/// Its canonical tool output is the batch index.
fn build_receipt(index: u64, signer: &ReceiptSigner<'_>, pin: &PublicKey) -> (ChioReceipt, String) {
    let content = canonical_json_bytes(&index).expect("canonical fixture output");
    let metadata = serde_json::json!({
        "financial": {
            "cost_charged": 100 + index, "currency": "USD", "settlement_status": "settled"
        }
    });
    let action = ToolCallAction::from_parameters(serde_json::json!({"i": index}))
        .expect("test action constructs");
    let mut body = ChioReceiptBody {
        id: format!("rcpt-{index:03}"),
        timestamp: 1_000 + index,
        capability_id: format!("cap-{index}"),
        tool_server: "srv".to_string(),
        tool_name: "tool".to_string(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: sha256_hex(&content),
        policy_hash: "policy-1".to_string(),
        evidence: vec![GuardEvidence {
            guard_name: "G".to_string(),
            verdict: true,
            details: None,
        }],
        metadata: Some(metadata),
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer: pin.id(),
        subject: None,
    };
    // The seed becomes the signing nonce. Compute the final id from the
    // nonce-bound body without binding a second nonce.
    body.id = chio_receipt_id(&body).expect("canonical receipt id computes");
    let receipt = sign_receipt(body, signer, &content).expect("test receipt signs");
    assert_eq!(receipt.signer, pin.id());
    assert_eq!(receipt.subject, None);
    assert!(receipt
        .verify_signature(pin)
        .expect("verify finalized receipt"));
    let canonical_id = chio_receipt_id(&receipt.body()).expect("final receipt id");
    assert_eq!(receipt.id, canonical_id);
    (receipt, canonical_id)
}

#[test]
fn ten_receipts_produce_ten_settlements_with_byte_identical_receipts() {
    let (slot, pin) = receipt_slot();
    let signer = ReceiptSigner::new(&slot).expect("Receipt role");
    let signed: Vec<(ChioReceipt, String)> =
        (0..10).map(|i| build_receipt(i, &signer, &pin)).collect();
    let receipts: Vec<&ChioReceipt> = signed.iter().map(|(r, _)| r).collect();
    let expected_ids: Vec<&str> = signed.iter().map(|(_, id)| id.as_str()).collect();

    // Baseline canonical bytes computed BEFORE any hook is invoked.
    let baseline_bytes: Vec<Vec<u8>> = receipts
        .iter()
        .map(|receipt| canonical_json_bytes(*receipt).expect("baseline canonical bytes"))
        .collect();

    let hook = Arc::new(RecordingHook::new());
    let hook_handle: Arc<dyn SettlementHook> = hook.clone();

    let mut statuses = Vec::with_capacity(receipts.len());
    for receipt in &receipts {
        statuses.push(settlement_observer::run_observer(
            Some(&hook_handle),
            receipt,
            std::slice::from_ref(&pin),
            &chio_settle::SettlementIdempotencyKey {
                receipt_id: receipt.id.clone(),
                row_version: 1,
            },
        ));
    }

    // Invariant 1: ten observations, ten outcomes, each one accepted.
    assert_eq!(statuses.len(), 10);
    let observed = hook.snapshot();
    assert_eq!(observed.len(), 10);

    let mut accepted_transcripts = Vec::new();
    for status in &statuses {
        match status {
            SettlementObserverStatus::Observed {
                outcome: SettlementOutcome::Accepted { transcript_id, .. },
            } => accepted_transcripts.push(transcript_id.clone()),
            other => panic!("expected accepted outcome, got {other:?}"),
        }
    }
    assert_eq!(accepted_transcripts.len(), 10);

    // Invariant 2: receipts are byte-identical pre and post observer.
    for (receipt, baseline) in receipts.iter().zip(baseline_bytes.iter()) {
        let after = canonical_json_bytes(*receipt).expect("post-observer canonical bytes");
        assert_eq!(
            &after, baseline,
            "settlement hook must NEVER mutate receipt bytes"
        );
    }

    // Invariant 3: observation order matches receipt order, and the
    // documented `(finalized_at, receipt_id)` ordering key sorts the
    // same as input order (here strictly increasing finalized_at).
    // Each expected id was recomputed from the finalized body.
    for (i, observation) in observed.iter().enumerate() {
        assert_eq!(observation.receipt_id, expected_ids[i]);
        assert_eq!(observation.finalized_at, 1_000 + i as u64);
        let key = observation.ordering_key();
        assert_eq!(key.0, observation.finalized_at);
        assert_eq!(key.1, observation.receipt_id.as_str());
    }

    // Invariant 4: the schema constants stay pinned; this is a thin
    // belt-and-suspenders check so a refactor that re-tags the
    // observer-status frame trips the integration test before it
    // reaches a downstream subscriber.
    assert_eq!(
        SETTLEMENT_OBSERVER_STATUS_SCHEMA,
        "chio.settle.observer-status.v1"
    );
}

#[test]
fn no_settlement_baseline_matches_with_settlement_canonical_bytes() {
    let (slot, pin) = receipt_slot();
    let signer = ReceiptSigner::new(&slot).expect("Receipt role");
    let pins = std::slice::from_ref(&pin);
    let recording = Arc::new(RecordingHook::new());
    let hook: Arc<dyn SettlementHook> = recording.clone();
    let mut expected_order = Vec::with_capacity(10);

    for index in 0..10 {
        let (receipt, id) = build_receipt(index, &signer, &pin);
        let key = chio_settle::SettlementIdempotencyKey {
            receipt_id: id.clone(),
            row_version: 1,
        };
        expected_order.push((receipt.timestamp, id));

        // Compare the exact same signed input across both observer paths.
        let baseline = canonical_json_bytes(&receipt).expect("baseline canonical bytes");
        assert_eq!(
            settlement_observer::run_observer(None, &receipt, pins, &key),
            SettlementObserverStatus::NotRegistered
        );
        assert_eq!(
            baseline,
            canonical_json_bytes(&receipt).expect("no-hook canonical bytes")
        );
        let status = settlement_observer::run_observer(Some(&hook), &receipt, pins, &key);
        assert!(matches!(
            status,
            SettlementObserverStatus::Observed {
                outcome: SettlementOutcome::Accepted { .. },
            }
        ));
        let observed = canonical_json_bytes(&receipt).expect("observed canonical bytes");
        assert_eq!(
            baseline, observed,
            "receipts byte-equivalent under no-settlement vs with-settlement"
        );

        // Sign the original fixture again, preserving its seed. Both
        // signatures are verified independently in build_receipt.
        let (resigned, _) = build_receipt(index, &signer, &pin);
        assert_eq!(receipt.id, resigned.id);
        assert_eq!(
            canonical_json_bytes(&ChioReceiptSigningBody::from(&receipt.body()))
                .expect("canonical signing body"),
            canonical_json_bytes(&ChioReceiptSigningBody::from(&resigned.body()))
                .expect("canonical re-signed body")
        );
    }

    let observed = recording.snapshot();
    assert_eq!(observed.len(), 10);
    for (observation, (timestamp, id)) in observed.iter().zip(&expected_order) {
        assert_eq!(observation.ordering_key(), (*timestamp, id.as_str()));
    }
}
