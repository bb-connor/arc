//! A partial OTEL batch retry never mints a duplicate signed receipt; ids are
//! stable across attempts and per-span accounting reconciles.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_kernel::receipt_store::{
    ReceiptStoreError, ReceiptTrustController, ReceiptTrustSource, TrustedKernelKeys,
};
use chio_otel_receipt_exporter::ingress::{OtlpGrpcIngress, OtlpGrpcTraceExport, OtlpSpan};
use chio_otel_receipt_exporter::sink::{
    CanonicalChioReceipt, CanonicalReceiptSink, OTelReceiptExportError, ReceiptStoreSink,
    ReceiptStoreSinkConfig,
};
use proptest::prelude::*;

/// A sink that logs every appended receipt id and fails once (retryable) after
/// `fail_after` successful appends, then accepts everything.
struct FlakySink {
    appended_ids: Mutex<Vec<String>>,
    attempts: Mutex<Vec<CanonicalChioReceipt>>,
    ok_count: AtomicUsize,
    fail_after: usize,
    armed: AtomicBool,
}

impl FlakySink {
    fn new(fail_after: usize) -> Arc<Self> {
        Arc::new(Self {
            appended_ids: Mutex::new(Vec::new()),
            attempts: Mutex::new(Vec::new()),
            ok_count: AtomicUsize::new(0),
            fail_after,
            armed: AtomicBool::new(true),
        })
    }
}

impl CanonicalReceiptSink for FlakySink {
    fn append_chio_receipt_canonical(
        &self,
        receipt: CanonicalChioReceipt,
    ) -> Result<(), ReceiptStoreError> {
        self.attempts.lock().unwrap().push(receipt.clone());
        let so_far = self.ok_count.load(Ordering::SeqCst);
        if so_far == self.fail_after && self.armed.swap(false, Ordering::SeqCst) {
            // One retryable failure (Pool) at the boundary.
            return Err(ReceiptStoreError::Pool(
                "commit actor saturated".to_string(),
            ));
        }
        self.ok_count.fetch_add(1, Ordering::SeqCst);
        self.appended_ids
            .lock()
            .expect("test lock")
            .push(receipt.receipt_id().to_string());
        Ok(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn otel_partial_retry_never_duplicates(n in 1usize..12, k in 0usize..12) {
        let k = k % n; // fail boundary within the batch
        let sink = FlakySink::new(k);
        let key = Keypair::generate();
        let pin = key.public_key();
        let authority = TestAuthority::new([pin.clone()]);
        let store_sink = ReceiptStoreSink::new_canonical(sink.clone(), authority.config(key, &pin));
        let ingress = OtlpGrpcIngress::new(store_sink);
        let export = build_span_batch(n);

        // First attempt enqueues + drains, appends k, then hits the retryable
        // failure; the batch (and its resume cursor) is retained in the queue.
        let first = ingress.export(&export);
        prop_assert!(
            matches!(first, Err(OTelReceiptExportError::ReceiptStore(ReceiptStoreError::Pool(_)))),
            "expected a retryable failure after k appends"
        );
        prop_assert_eq!(sink.ok_count.load(Ordering::SeqCst), k);

        // Retry: drain resumes the retained batch at cursor k with the SAME ids
        // and completes (never re-enqueues, never re-signs from span 0).
        let second = ingress.drain();
        prop_assert!(second.is_ok(), "retry completes: {second:?}");

        let ids = sink.appended_ids.lock().expect("test lock").clone();
        let mut distinct = ids.clone();
        distinct.sort();
        distinct.dedup();
        // Exactly n appends, all distinct (no re-mint of the first k with fresh
        // otel-<uuid> ids on retry).
        prop_assert_eq!(ids.len(), n, "no duplicate appends: {:?}", ids);
        prop_assert_eq!(distinct.len(), n, "ids stable and unique: {:?}", ids);
        let attempts = sink.attempts.lock().unwrap();
        prop_assert_eq!(attempts.len(), n + 1);
        prop_assert_eq!(attempts[k].receipt_id(), ids[k].as_str());
        prop_assert_eq!(attempts[k].canonical_bytes(), attempts[k + 1].canonical_bytes());
    }
}

struct TestAuthority {
    enrolled: DisjointRoleKeys,
    decisions: TrustedKernelKeys,
    controller: ReceiptTrustController,
    source: ReceiptTrustSource,
}

impl TestAuthority {
    fn new(ingress_pins: impl IntoIterator<Item = PublicKey>) -> Self {
        let decision_pin = Keypair::generate().public_key();
        let pins = ingress_pins.into_iter().chain([decision_pin.clone()]);
        let enrolled =
            DisjointRoleKeys::from_pins(pins.map(|pin| (AuthorityRole::Receipt, pin))).unwrap();
        let decisions = TrustedKernelKeys::new([decision_pin], &enrolled).unwrap();
        let (controller, source) = ReceiptTrustController::new(decisions.clone());
        Self {
            enrolled,
            decisions,
            controller,
            source,
        }
    }

    fn config(&self, key: Keypair, pin: &PublicKey) -> ReceiptStoreSinkConfig {
        let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
        let mut config =
            ReceiptStoreSinkConfig::new(signer, pin.id(), &self.enrolled, self.source.clone())
                .unwrap();
        config.policy_hash = "policy-otel-retry".to_string();
        config.default_capability_id = "cap-default".to_string();
        config.default_tool_server = "srv-default".to_string();
        config.default_tool_name = "tool-default".to_string();
        config
    }
}

struct PartialBatch {
    store: Arc<FlakySink>,
    receipts: Vec<CanonicalChioReceipt>,
    cursor: usize,
}

impl PartialBatch {
    fn start(config: ReceiptStoreSinkConfig, pin: &PublicKey) -> Self {
        let store = FlakySink::new(1);
        let tenant = config.tenant_id.clone();
        let sink = ReceiptStoreSink::new_canonical(store.clone(), config);
        let receipts = sink.prepare_receipts(&build_span_batch(2)).unwrap();
        assert_eq!(receipts.len(), 2);
        for receipt in &receipts {
            assert_eq!(receipt.receipt().tenant_id, tenant);
            assert!(receipt.receipt().verify_signature(pin).unwrap());
        }
        let mut cursor = 0;
        assert!(matches!(
            sink.append_from(&receipts, &mut cursor),
            Err(OTelReceiptExportError::ReceiptStore(
                ReceiptStoreError::Pool(_)
            ))
        ));
        assert_eq!(cursor, 1);
        assert_eq!(store.attempts.lock().unwrap().len(), 2);
        Self {
            store,
            receipts,
            cursor,
        }
    }

    fn assert_refused(&mut self, config: ReceiptStoreSinkConfig) {
        let sink = ReceiptStoreSink::new_canonical(self.store.clone(), config);
        assert!(matches!(
            sink.append_from(&self.receipts, &mut self.cursor),
            Err(OTelReceiptExportError::IngressAuthority)
        ));
        assert_eq!(self.cursor, 1);
        assert_eq!(self.store.attempts.lock().unwrap().len(), 2);
        assert_eq!(
            self.store.appended_ids.lock().unwrap().as_slice(),
            [self.receipts[0].receipt_id()]
        );
    }
}

#[test]
fn append_from_refuses_foreign_signer_and_foreign_tenant() {
    let key = Keypair::generate();
    let pin = key.public_key();
    let foreign = Keypair::generate();
    let foreign_pin = foreign.public_key();
    let authority = TestAuthority::new([pin.clone(), foreign_pin.clone()]);
    let mut config = authority.config(key, &pin);
    config.tenant_id = Some("tenant-a".into());
    let mut batch = PartialBatch::start(config.clone(), &pin);

    let mut other_signer = authority.config(foreign, &foreign_pin);
    other_signer.tenant_id = config.tenant_id.clone();
    batch.assert_refused(other_signer);
    let mut other_tenant = config.clone();
    other_tenant.tenant_id = Some("tenant-b".into());
    batch.assert_refused(other_tenant);

    let original = ReceiptStoreSink::new_canonical(batch.store.clone(), config);
    original
        .append_from(&batch.receipts, &mut batch.cursor)
        .unwrap();
    assert_eq!(batch.cursor, 2);
    assert_eq!(
        batch.store.appended_ids.lock().unwrap().as_slice(),
        [
            batch.receipts[0].receipt_id(),
            batch.receipts[1].receipt_id()
        ]
    );
}

#[test]
fn append_from_refuses_withdrawn_decision_trust() {
    let key = Keypair::generate();
    let pin = key.public_key();
    let authority = TestAuthority::new([pin.clone()]);
    let config = authority.config(key, &pin);
    let mut batch = PartialBatch::start(config.clone(), &pin);
    authority.controller.withdraw().unwrap();
    batch.assert_refused(config);
}

#[test]
fn append_from_refuses_replaced_snapshot_even_with_the_same_decision_keys() {
    let key = Keypair::generate();
    let pin = key.public_key();
    let authority = TestAuthority::new([pin.clone()]);
    let config = authority.config(key.clone(), &pin);
    let mut batch = PartialBatch::start(config.clone(), &pin);
    authority
        .controller
        .replace(authority.decisions.clone())
        .unwrap();
    batch.assert_refused(config);
    // Fresh admission cannot rebind receipts prepared under the old snapshot.
    batch.assert_refused(authority.config(key, &pin));
}

fn build_span_batch(n: usize) -> OtlpGrpcTraceExport {
    let trace_id = "0123456789abcdef0123456789abcdef";
    let spans = (0..n)
        .map(|index| {
            // span_id must be 16 non-zero lowercase hex chars; offset by 1.
            let span_id = format!("{:016x}", index + 1);
            OtlpSpan::new(trace_id, span_id, "gen_ai.tool.call")
                .with_attribute("chio.verdict", serde_json::json!("allow"))
        })
        .collect();
    OtlpGrpcTraceExport::from_spans(spans)
}
