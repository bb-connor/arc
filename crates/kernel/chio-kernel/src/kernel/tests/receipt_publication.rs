use super::*;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use crate::kernel::receipt_identity::ReceiptTenant;
use chio_core_types::crypto::{sha256_hex, AuthorityRole, RoleKeyResolver};

#[path = "receipt_publication/concurrency.rs"]
mod concurrency;
#[path = "receipt_publication/durable.rs"]
mod durable;
#[path = "receipt_publication/ordering.rs"]
mod ordering;

#[derive(Clone, Copy)]
enum AppendMode {
    Acknowledged,
    CommittedThenTimeout,
    CommittedThenPanic,
    QueuedThenTimeout,
}

#[derive(Default)]
struct Journal {
    committed: Vec<ChioReceipt>,
    queued: Vec<ChioReceipt>,
}

struct PublicationStore {
    mode: AppendMode,
    journal: Arc<Mutex<Journal>>,
}

impl ReceiptStore for PublicationStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        let mut journal = self.journal.lock().unwrap();
        match self.mode {
            AppendMode::Acknowledged => {
                journal.committed.push(receipt.clone());
                return Ok(());
            }
            AppendMode::CommittedThenTimeout => journal.committed.push(receipt.clone()),
            AppendMode::CommittedThenPanic => {
                journal.committed.push(receipt.clone());
                drop(journal);
                panic!("append committed before callback panic");
            }
            AppendMode::QueuedThenTimeout => journal.queued.push(receipt.clone()),
        }
        Err(ReceiptStoreError::Timeout {
            operation: "append_chio_receipt".to_owned(),
            timeout_ms: 1,
        })
    }

    fn append_child_receipt(&self, _: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        unreachable!("this fixture has no children")
    }

    fn load_chio_receipt(&self, id: &str) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        Ok(self
            .journal
            .lock()
            .unwrap()
            .committed
            .iter()
            .find(|r| r.id == id)
            .cloned())
    }

    fn flush_receipt_writes(&self) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        let mut journal = self.journal.lock().unwrap();
        let queued = std::mem::take(&mut journal.queued);
        journal.committed.extend(queued);
        Ok(ReceiptFlushReport::default())
    }
}

// These fixtures exercise storage without an authenticated tool admission.
// Capture the signing slot before publication, including when a different
// kernel owns the store. Never source the verification pin from the receipt.
fn sign_storage_receipt(
    kernel: &ChioKernel,
    original: &KernelAuthoritySnapshot,
    params: ReceiptParams<'_>,
) -> ChioReceipt {
    assert!(params.subject.is_none());
    let id = original
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .unwrap();
    let pin = original.resolve(AuthorityRole::Receipt, &id).unwrap();
    assert_eq!(pin.id(), id);
    let content_hash = sha256_hex(&params.canonical_content);
    let receipt = kernel
        .build_and_sign_receipt(original, None, params)
        .unwrap();
    assert_eq!(receipt.signer, id);
    assert!(receipt.subject.is_none());
    assert_eq!(receipt.content_hash, content_hash);
    assert!(receipt.verify_signature(&pin).unwrap());
    receipt
}

fn signed_receipt() -> (Arc<KernelAuthoritySnapshot>, ChioReceipt) {
    let kernel = make_kernel(make_config());
    let original = kernel.authority_snapshot();
    let capability = make_capability(
        &kernel,
        &make_keypair(),
        make_scope(vec![make_grant("srv-a", "read_file")]),
        300,
    );
    let request = make_request("publication-test", &capability, "read_file", "srv-a");
    let timestamp = current_unix_timestamp();
    let denial = Denial::new(crate::ClientDenialCode::Denied, "publication fixture");
    let refusal = kernel
        .prepare_refusal_receipt_metadata(
            &original,
            ReceiptTenant::LocalSystem,
            &request.request_id,
            RefusalReceiptMetadata::new(None, IdentityDisposition::Reusable),
        )
        .unwrap();
    let request_metadata = request_receipt_metadata(
        &request,
        kernel.attestation_trust_policy.as_ref(),
        timestamp,
        refusal.as_ref(),
        crate::receipt_support::ReceiptApprovalEvidence::UnauthenticatedRefusal,
    )
    .unwrap();
    let content = receipt_content_for_output(None, None).unwrap();
    let receipt = sign_storage_receipt(
        &kernel,
        &original,
        ReceiptParams {
            request_id: Some(&request.request_id),
            capability_id: &capability.id,
            subject: None,
            tool_name: &request.tool_name,
            server_id: &request.server_id,
            decision: Decision::Deny {
                reason: denial.detail().to_string(),
                guard: "kernel".to_string(),
            },
            action: ToolCallAction::from_parameters(request.arguments.clone()).unwrap(),
            content_hash: content.content_hash,
            canonical_content: content.canonical_content,
            metadata: merge_metadata_objects(
                merge_metadata_objects(
                    merge_metadata_objects(content.metadata, request_metadata),
                    refusal,
                ),
                receipt_attribution_metadata(&capability, None).unwrap(),
            ),
            timestamp,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
        },
    );
    (original, receipt)
}

fn fixture(mode: AppendMode) -> (ChioKernel, Arc<Mutex<Journal>>) {
    let mut kernel = make_kernel(make_config());
    let journal = Arc::new(Mutex::new(Journal::default()));
    kernel
        .set_receipt_store(Box::new(PublicationStore {
            mode,
            journal: Arc::clone(&journal),
        }))
        .unwrap();
    (kernel, journal)
}

#[test]
fn committed_timeout_reports_original_receipt_as_unresolved() {
    let (original, receipt) = signed_receipt();
    let (kernel, journal) = fixture(AppendMode::CommittedThenTimeout);
    let error = kernel.record_chio_receipt(&original, &receipt).unwrap_err();
    assert_eq!(journal.lock().unwrap().committed.len(), 1);
    let report = error.report();
    assert_eq!(report.code, "CHIO-KERNEL-RECEIPT-APPEND-OUTCOME-UNKNOWN");
    assert_eq!(report.context["receipt_id"], receipt.id);
}

#[test]
fn queued_timeout_cannot_be_treated_as_a_refused_append() {
    let (original, receipt) = signed_receipt();
    let (kernel, journal) = fixture(AppendMode::QueuedThenTimeout);
    let error = kernel.record_chio_receipt(&original, &receipt).unwrap_err();
    assert!(journal.lock().unwrap().committed.is_empty());
    assert_eq!(journal.lock().unwrap().queued.len(), 1);
    kernel
        .with_receipt_store(|store| Ok(store.flush_receipt_writes()?))
        .unwrap();
    assert_eq!(journal.lock().unwrap().committed.len(), 1);
    assert_eq!(journal.lock().unwrap().committed[0].id, receipt.id);
    let report = error.report();
    assert_eq!(report.code, "CHIO-KERNEL-RECEIPT-APPEND-OUTCOME-UNKNOWN");
    assert_eq!(report.context["receipt_id"], receipt.id);
}

struct TraceObserver;
impl RuntimeTraceObserver for TraceObserver {
    fn observe(&self, _: RuntimeTraceEvent) {}
}

#[test]
fn trace_failure_after_append_reports_committed_receipt() {
    let (original, receipt) = signed_receipt();
    let (mut kernel, journal) = fixture(AppendMode::Acknowledged);
    kernel.set_runtime_trace_observer(Arc::new(TraceObserver));
    kernel
        .runtime_trace_sequence
        .store(u64::MAX, Ordering::SeqCst);
    let error = kernel.record_chio_receipt(&original, &receipt).unwrap_err();
    assert_eq!(journal.lock().unwrap().committed.len(), 1);
    assert_eq!(kernel.receipt_log().len(), 1);
    let report = error.report();
    assert_eq!(report.code, "CHIO-KERNEL-DELIVERY-FAILED-AFTER-RECEIPT");
    assert_eq!(report.context["receipt_id"], receipt.id);
    assert_eq!(report.context["step"], "trace");
}

#[test]
fn acknowledged_append_records_one_receipt() {
    let (original, receipt) = signed_receipt();
    let (kernel, journal) = fixture(AppendMode::Acknowledged);
    kernel.record_chio_receipt(&original, &receipt).unwrap();
    assert_eq!(journal.lock().unwrap().committed.len(), 1);
    assert_eq!(kernel.receipt_log().len(), 1);
}

#[test]
fn producer_append_panic_preserves_unknown_identity_and_recovery_locks() {
    let (original, receipt) = signed_receipt();
    let (kernel, journal) = fixture(AppendMode::CommittedThenPanic);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        kernel.record_chio_receipt(&original, &receipt)
    }));
    assert_eq!(journal.lock().unwrap().committed.len(), 1);
    assert!(
        kernel.publication_sync.receipts.try_write().is_ok(),
        "producer poisoned receipt write lock"
    );
    assert!(
        kernel.publication_sync.fence.try_write().is_ok(),
        "producer poisoned trace transition lock"
    );
    let error = result
        .expect("append panic must become an unknown publication result")
        .unwrap_err();
    assert_eq!(
        error.report().code,
        "CHIO-KERNEL-RECEIPT-APPEND-OUTCOME-UNKNOWN"
    );
    assert_eq!(error.report().context["receipt_id"], receipt.id);
}
