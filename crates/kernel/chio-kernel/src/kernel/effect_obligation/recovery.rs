//! Retained evidence has one owner until persistence is authoritative.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use chio_core::crypto::{sha256_hex, AuthorityRole, KeyId, RoleKeyResolver};
use chio_core::PublicKey;
use chio_kernel_core::VerifiedCapability;
use chio_security_types::clock::Clock;
use tokio::sync::OwnedSemaphorePermit;

use super::evidence::{EvidencePool, EvidenceSlot};
use crate::kernel::nested_flow_bridge::child::ReservedChild;
use crate::kernel::{ChildReceiptLog, ReceiptLog, RuntimeTraceEvent, RuntimeTraceObserver};
use crate::receipt_store::{PendingSettlementObservation, ReceiptStore};
use crate::{
    ChildRequestReceipt, ChildRequestReceiptBody, ChioReceipt, ChioReceiptBody, KernelError,
};

const RETRY_MIN: Duration = Duration::from_millis(20);
const RETRY_MAX: Duration = Duration::from_secs(5);

pub(in crate::kernel) struct PreparedFaultReceipt {
    pub body: ChioReceiptBody,
    pub canonical_content: Vec<u8>,
}

pub(in crate::kernel) enum PendingPostEffectEvidence {
    ChildrenOnly,
    Unsigned {
        fault: PreparedFaultReceipt,
    },
    Signed {
        receipt: ChioReceipt,
    },
    Unknown {
        receipt_id: String,
        body_ref: chio_core::Hash,
        kernel_key: PublicKey,
        fault: PreparedFaultReceipt,
    },
}

pub(in crate::kernel) struct UnknownChildAppend {
    pub receipt_id: String,
    pub body_ref: chio_core::Hash,
    pub kernel_key: PublicKey,
}

pub(in crate::kernel) enum PendingChildReceipt {
    Unsigned(ReservedChild),
    Signed(ChildRequestReceipt),
}

/// Immutable verification evidence from one evaluation. The queue retains
/// the original public selection without signing or restart authority.
pub(in crate::kernel) struct RecoveryBinding {
    pub(super) cancellation: Option<super::cancellation::ArmedCancellation>,
    key: PublicKey,
    subject: KeyId,
    tenant_id: Option<String>,
    admission: super::DischargeBinding,
    request: chio_core::Hash,
    parent: Option<(crate::SessionId, crate::RequestId)>,
}

impl RecoveryBinding {
    pub(super) fn mismatch() -> KernelError {
        KernelError::ReceiptSigningFailed(
            "post-effect evidence differs from the original admission or Receipt selection".into(),
        )
    }

    pub(in crate::kernel) fn new(
        snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
        verified: &VerifiedCapability,
        request: &crate::ToolCallRequest,
        parent: Option<&crate::OperationContext>,
        admission: &super::DischargeBinding,
        tenant_id: Option<String>,
    ) -> Result<Self, KernelError> {
        let issuer = snapshot
            .current_capability_issuer(&verified.issuer())
            .ok_or_else(|| {
                eprintln!("FENCEDX recovery issuer-not-current issuer={}", verified.issuer());
                Self::mismatch()
            })?;
        if !verified.matches_verified_token_body(&request.capability) {
            eprintln!("FENCEDX recovery body-differs capability={}", request.capability.id);
            return Err(Self::mismatch());
        }
        if !request.capability.verify_signature(&issuer).map_err(|error| {
            eprintln!("FENCEDX recovery signature-error {error}");
            Self::mismatch()
        })? {
            eprintln!("FENCEDX recovery signature-false");
            return Err(Self::mismatch());
        }
        // A verify-only entry must never substitute for the installed slot.
        let role = AuthorityRole::Receipt;
        let id = snapshot.authorities().key_id(role).ok_or_else(|| {
            eprintln!("FENCEDX recovery no-receipt-slot");
            Self::mismatch()
        })?;
        let key = snapshot.resolve(role, &id).ok_or_else(Self::mismatch)?;
        if key.id() != id
            || !snapshot.authorities().slot_keys().any(|(slot, pin)| {
                slot == role && pin.id() == id && pin.as_bytes() == key.as_bytes()
            })
        {
            return Err(Self::mismatch());
        }
        Ok(Self {
            cancellation: None,
            key,
            subject: verified.subject(),
            tenant_id,
            admission: admission.clone(),
            request: Self::request_digest(
                &request.request_id,
                verified.id(),
                &request.server_id,
                &request.tool_name,
                &request.arguments,
            )?,
            parent: parent.map(|context| (context.session_id.clone(), context.request_id.clone())),
        })
    }

    fn request_digest(
        request_id: &str,
        capability_id: &str,
        server: &str,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Result<chio_core::Hash, KernelError> {
        let bytes =
            chio_core::canonical_json_bytes(&(request_id, capability_id, server, tool, arguments))
                .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
        Ok(chio_core::sha256(&bytes))
    }

    pub(super) fn require_context(
        &self,
        binding: &super::DischargeBinding,
        verified: &VerifiedCapability,
        tenant: Option<&str>,
        parent: Option<&crate::OperationContext>,
    ) -> Result<(), KernelError> {
        if &self.admission != binding
            || self.subject != verified.subject()
            || self.tenant_id.as_deref() != tenant
            || self.parent.as_ref().map(|(s, r)| (s, r))
                != parent.map(|context| (&context.session_id, &context.request_id))
        {
            return Err(Self::mismatch());
        }
        Ok(())
    }

    pub(in crate::kernel) fn key(&self) -> &PublicKey {
        &self.key
    }

    fn matches_key(&self, key: &PublicKey) -> bool {
        self.key.id() == key.id() && self.key.as_bytes() == key.as_bytes()
    }

    /// Identify a submission by its authenticated body. Hedged signing can
    /// produce several valid envelopes for exactly this body.
    pub(in crate::kernel) fn verify_receipt(
        &self,
        receipt: &ChioReceipt,
    ) -> Result<chio_core::Hash, KernelError> {
        self.admission.validate_receipt(receipt)?;
        if receipt.tenant_id != self.tenant_id
            || receipt.signer != self.key.id()
            || !receipt
                .verify_signature_for_subject(&self.key, &self.subject)
                .map_err(|_| Self::mismatch())?
            || !receipt.action.verify_hash().map_err(|_| Self::mismatch())?
        {
            return Err(Self::mismatch());
        }
        let request_id = receipt
            .metadata
            .as_ref()
            .and_then(|value| value.pointer("/receipt_context/request_id"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(Self::mismatch)?;
        if self.request
            != Self::request_digest(
                request_id,
                &receipt.capability_id,
                &receipt.tool_server,
                &receipt.tool_name,
                &receipt.action.parameters,
            )?
        {
            return Err(Self::mismatch());
        }
        chio_core::receipt::receipt_body_ref(receipt).map_err(|_| Self::mismatch())
    }

    fn require_child(&self, child: &ChildRequestReceiptBody) -> Result<(), KernelError> {
        if !self.parent.as_ref().is_some_and(|(session, parent)| {
            session == &child.session_id && parent == &child.parent_request_id
        }) || !self.matches_key(&child.kernel_key)
            || child.policy_hash != self.admission.policy_hash
            || child.parent_request_id == child.request_id
        {
            return Err(Self::mismatch());
        }
        Ok(())
    }

    pub(in crate::kernel) fn verify_child(
        &self,
        child: &ChildRequestReceipt,
    ) -> Result<chio_core::Hash, KernelError> {
        self.require_child(&child.body())?;
        if !child
            .verify_signature(&self.key)
            .map_err(|_| Self::mismatch())?
        {
            return Err(Self::mismatch());
        }
        chio_core::receipt::child_receipt_body_ref(child).map_err(|_| Self::mismatch())
    }
}

pub(in crate::kernel) struct PendingPostEffectRecord {
    pub original: RecoveryBinding,
    pub evidence: PendingPostEffectEvidence,
    pub child_receipts: Vec<PendingChildReceipt>,
    pub unknown_child: Option<UnknownChildAppend>,
}

struct ReceiptIdentity {
    id: String,
    body_ref: chio_core::Hash,
    key: PublicKey,
}

struct BufferedRecord {
    original: RecoveryBinding,
    evidence: PendingPostEffectEvidence,
    children: VecDeque<PendingChildReceipt>,
    unknown_child: Option<UnknownChildAppend>,
    submitted: Option<ReceiptIdentity>,
    _kernel: OwnedSemaphorePermit,
    _host: OwnedSemaphorePermit,
    _kernel_bytes: OwnedSemaphorePermit,
    _host_bytes: OwnedSemaphorePermit,
}

pub(super) struct EvidenceQueue {
    records: Mutex<VecDeque<BufferedRecord>>,
    wake: Condvar,
    settled: Condvar,
    pending: AtomicUsize,
    failed_attempts: AtomicU64,
    producers: AtomicUsize,
    stopping: AtomicBool,
    worker_exited: AtomicBool,
}

pub(super) struct EvidenceProducer {
    pub(super) queue: Arc<EvidenceQueue>,
}

impl Drop for EvidenceProducer {
    fn drop(&mut self) {
        let _records = self
            .queue
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.queue.producers.fetch_sub(1, Ordering::AcqRel);
        self.queue.wake.notify_all();
    }
}

impl EvidenceQueue {
    fn request_stop(&self) {
        // Serialize the predicate change with the worker's atomic wait entry.
        let _records = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.stopping.store(true, Ordering::Release);
        self.wake.notify_all();
    }

    pub(super) fn register_producer(self: Arc<Self>) -> EvidenceProducer {
        self.producers.fetch_add(1, Ordering::AcqRel);
        EvidenceProducer { queue: self }
    }

    #[cfg(test)]
    pub(super) fn empty_for_test() -> Arc<Self> {
        Arc::new(Self {
            records: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            settled: Condvar::new(),
            pending: AtomicUsize::new(0),
            failed_attempts: AtomicU64::new(0),
            producers: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            worker_exited: AtomicBool::new(false),
        })
    }

    pub(super) fn buffer(
        &self,
        pending: PendingPostEffectRecord,
        kernel: OwnedSemaphorePermit,
        host: OwnedSemaphorePermit,
        kernel_bytes: OwnedSemaphorePermit,
        host_bytes: OwnedSemaphorePermit,
    ) {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // Every producer acquired a slot before dispatch. Its record fits in
        // the capacity reserved when this worker was created.
        self.pending.fetch_add(1, Ordering::Release);
        records.push_back(BufferedRecord {
            original: pending.original,
            evidence: pending.evidence,
            children: pending.child_receipts.into(),
            unknown_child: pending.unknown_child,
            submitted: None,
            _kernel: kernel,
            _host: host,
            _kernel_bytes: kernel_bytes,
            _host_bytes: host_bytes,
        });
        self.wake.notify_one();
    }

    fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    /// Wake every drain waiter after a flush attempt settles or the worker
    /// exits. The records lock orders the notification after the state change.
    fn notify_settled(&self) {
        let _records = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.settled.notify_all();
    }

    /// Block until every retained record is persisted. A failed flush attempt
    /// or a stopped worker returns at once; recovery keeps retrying.
    pub(super) fn await_drained(&self) -> Result<(), KernelError> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| KernelError::Internal("post-effect evidence queue poisoned".into()))?;
        let failures = self.failed_attempts.load(Ordering::Acquire);
        loop {
            let buffered = self.pending();
            if buffered == 0 {
                return Ok(());
            }
            if self.failed_attempts.load(Ordering::Acquire) != failures {
                return Err(KernelError::PostEffectEvidencePending { buffered });
            }
            if self.worker_exited.load(Ordering::Acquire) {
                return Err(KernelError::Internal(
                    "post-effect evidence worker stopped".into(),
                ));
            }
            records = self
                .settled
                .wait(records)
                .map_err(|_| KernelError::Internal("post-effect evidence queue poisoned".into()))?;
        }
    }
}

/// Marks worker exit, including an unwind, for drain waiters.
struct WorkerExit(Arc<EvidenceQueue>);

impl Drop for WorkerExit {
    fn drop(&mut self) {
        self.0.worker_exited.store(true, Ordering::Release);
        self.0.notify_settled();
    }
}

pub(super) struct EvidenceRecoveryResources {
    pub(super) cancellations: super::cancellation::CancellationAuthorities,
    pub clock: Arc<dyn Clock>,
    pub store: Option<Arc<dyn ReceiptStore>>,
    pub log: Arc<Mutex<ReceiptLog>>,
    pub child_log: Arc<Mutex<ChildReceiptLog>>,
    pub publication_sync: Arc<crate::kernel::publication_sync::PublicationSync>,
    pub trace_sequence: Arc<AtomicU64>,
    pub trace_observer: Option<Arc<dyn RuntimeTraceObserver>>,
    pub append_budget: Duration,
    pub settlement_observation: bool,
}

pub(in crate::kernel) struct EvidenceRecovery {
    pool: EvidencePool,
    queue: Arc<EvidenceQueue>,
    worker: Option<JoinHandle<()>>,
    resources: Arc<EvidenceRecoveryResources>,
}

impl EvidenceRecovery {
    pub(super) fn new(
        pool: EvidencePool,
        capacity: usize,
        resources: EvidenceRecoveryResources,
    ) -> Result<Self, KernelError> {
        let mut records = VecDeque::new();
        records.try_reserve_exact(capacity).map_err(|_| {
            KernelError::Internal("cannot reserve post-effect evidence buffer".into())
        })?;
        let queue = Arc::new(EvidenceQueue {
            records: Mutex::new(records),
            wake: Condvar::new(),
            settled: Condvar::new(),
            pending: AtomicUsize::new(0),
            failed_attempts: AtomicU64::new(0),
            producers: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            worker_exited: AtomicBool::new(false),
        });
        let worker_queue = Arc::clone(&queue);
        let resources = Arc::new(resources);
        let worker_resources = Arc::clone(&resources);
        let worker = std::thread::Builder::new()
            .name("chio-effect-evidence".into())
            .spawn(move || recover(worker_queue, worker_resources))
            .map_err(|error| {
                KernelError::Internal(format!("evidence worker unavailable: {error}"))
            })?;
        Ok(Self {
            pool,
            queue,
            worker: Some(worker),
            resources,
        })
    }

    pub(super) fn matches_resources(&self, next: &EvidenceRecoveryResources) -> bool {
        fn same<T: ?Sized>(left: &Option<Arc<T>>, right: &Option<Arc<T>>) -> bool {
            match (left, right) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
        }
        self.resources
            .cancellations
            .same_source(&next.cancellations)
            && Arc::ptr_eq(&self.resources.trace_sequence, &next.trace_sequence)
            && same(&self.resources.store, &next.store)
            && same(&self.resources.trace_observer, &next.trace_observer)
            && self.resources.append_budget == next.append_budget
            && self.resources.settlement_observation == next.settlement_observation
    }

    pub(super) fn queue(&self) -> Arc<EvidenceQueue> {
        Arc::clone(&self.queue)
    }

    pub(super) fn is_idle(&self) -> bool {
        self.queue.pending() == 0 && self.pool.is_idle()
    }

    pub(in crate::kernel) fn acquire(
        &self,
        bytes: std::num::NonZeroUsize,
    ) -> Result<EvidenceSlot, KernelError> {
        let records = self
            .queue
            .records
            .lock()
            .map_err(|_| KernelError::Internal("post-effect evidence queue poisoned".into()))?;
        self.ensure_clear()?;
        let slot = self.pool.acquire(Arc::clone(&self.queue), bytes);
        drop(records);
        slot
    }

    pub(in crate::kernel) fn acquire_for_dispatched_child(
        &self,
        bytes: std::num::NonZeroUsize,
    ) -> Result<EvidenceSlot, KernelError> {
        let records = self
            .queue
            .records
            .lock()
            .map_err(|_| KernelError::Internal("post-effect evidence queue poisoned".into()))?;
        self.ensure_worker_running()?;
        let slot = self.pool.acquire(Arc::clone(&self.queue), bytes);
        drop(records);
        slot
    }

    pub(in crate::kernel) fn ensure_clear(&self) -> Result<(), KernelError> {
        if self.queue.pending() != 0 {
            return Err(KernelError::PostEffectEvidencePending {
                buffered: self.queue.pending(),
            });
        }
        self.ensure_worker_running()
    }

    // A panic outside the per-record retry boundary ends automatic recovery.
    // Dispatch stays closed and retained records remain unresolved in memory;
    // process exit loses that memory evidence.
    fn ensure_worker_running(&self) -> Result<(), KernelError> {
        if self.worker.as_ref().is_none_or(JoinHandle::is_finished) {
            return Err(KernelError::Internal(
                "post-effect evidence worker stopped".into(),
            ));
        }
        Ok(())
    }
}

impl Drop for EvidenceRecovery {
    fn drop(&mut self) {
        self.queue.request_stop();
        // Pending evidence outlives kernel teardown. The worker owns its
        // resources and exits only after the retained queue drains. A failed
        // store therefore keeps its bounded host permits charged.
        if let Some(worker) = self.worker.take().filter(JoinHandle::is_finished) {
            let _ = worker.join();
        }
    }
}

fn recover(queue: Arc<EvidenceQueue>, resources: Arc<EvidenceRecoveryResources>) {
    let _exit = WorkerExit(Arc::clone(&queue));
    let mut retry = RETRY_MIN;
    loop {
        let mut records = queue
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while records.is_empty()
            && (!queue.stopping.load(Ordering::Acquire)
                || queue.producers.load(Ordering::Acquire) != 0)
        {
            records = queue
                .wake
                .wait(records)
                .unwrap_or_else(|error| error.into_inner());
        }
        if queue.stopping.load(Ordering::Acquire)
            && records.is_empty()
            && queue.producers.load(Ordering::Acquire) == 0
        {
            return;
        }
        let Some(mut record) = records.pop_front() else {
            continue;
        };
        drop(records);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            resources.flush(&mut record)
        }));
        if matches!(result, Ok(Ok(()))) {
            queue.pending.fetch_sub(1, Ordering::AcqRel);
            drop(record);
            queue.notify_settled();
            retry = RETRY_MIN;
            continue;
        }
        let mut records = queue
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        records.push_back(record);
        queue.failed_attempts.fetch_add(1, Ordering::AcqRel);
        queue.settled.notify_all();
        let _waiting = queue
            .wake
            .wait_timeout_while(records, retry, |_| true)
            .unwrap_or_else(|error| error.into_inner());
        retry = retry.saturating_mul(2).min(RETRY_MAX);
    }
}

impl EvidenceRecoveryResources {
    fn flush(&self, record: &mut BufferedRecord) -> Result<(), KernelError> {
        let trace = self.publication_sync.fence(self.store.is_none(), false)?;
        let writes = self.publication_sync.receipts(true)?;
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.flush_locked(record)))
                .map_err(|_| {
                    KernelError::Internal("post-effect evidence callback panicked".into())
                })?;
        drop(writes);
        drop(trace);
        if let Some((receipt, sequence)) = result? {
            self.observe(receipt, sequence);
        }
        Ok(())
    }

    fn flush_locked(
        &self,
        record: &mut BufferedRecord,
    ) -> Result<Option<(ChioReceipt, Option<u64>)>, KernelError> {
        let original = &record.original;
        self.flush_children(original, &mut record.children, &mut record.unknown_child)?;
        if matches!(record.evidence, PendingPostEffectEvidence::ChildrenOnly) {
            return Ok(None);
        }
        if let Some(identity) = record.submitted.as_ref() {
            if let Some(receipt) = self.resolve_submitted(original, identity)? {
                let sequence = self.project(original, &receipt, identity.body_ref)?;
                return Ok(Some((receipt, sequence)));
            }
            record.submitted = None;
        }
        if let PendingPostEffectEvidence::Unknown {
            receipt_id,
            body_ref,
            kernel_key,
            ..
        } = &record.evidence
        {
            if let Some(receipt) = self.resolve_submitted(
                original,
                &ReceiptIdentity {
                    id: receipt_id.clone(),
                    body_ref: *body_ref,
                    key: kernel_key.clone(),
                },
            )? {
                let sequence = self.project(original, &receipt, *body_ref)?;
                return Ok(Some((receipt, sequence)));
            }
        }
        let receipt = match &record.evidence {
            PendingPostEffectEvidence::ChildrenOnly => return Ok(None),
            PendingPostEffectEvidence::Signed { receipt } => receipt.clone(),
            PendingPostEffectEvidence::Unsigned { fault }
            | PendingPostEffectEvidence::Unknown { fault, .. } => {
                if fault.body.tenant_id != original.tenant_id
                    || fault.body.signer != original.key().id()
                    || fault.body.subject != Some(original.subject)
                {
                    return Err(RecoveryBinding::mismatch());
                }
                let now = self.clock.read()?.unix_millis().get();
                let receipt = self.cancellations.sign(original, fault, now)?;
                // Retain the exact signature before any further verification,
                // clock, storage or projection can fail. A retry cannot issue
                // another cancellation for this admission.
                record.evidence = PendingPostEffectEvidence::Signed {
                    receipt: receipt.clone(),
                };
                receipt
            }
        };
        let body_ref = original.verify_receipt(&receipt)?;
        let observation = if self.store.is_some() && self.settlement_observation {
            Some(PendingSettlementObservation {
                next_visible_at_ms: self.clock.read()?.unix_millis().get(),
            })
        } else {
            None
        };
        let identity = ReceiptIdentity {
            id: receipt.id.clone(),
            body_ref,
            key: original.key().clone(),
        };
        // The same signed bytes are reusable only after a completed barrier
        // proves the previous submission absent.
        if let Some(store) = self.store.as_ref() {
            record.submitted = Some(identity);
            if let Some(observation) = observation {
                store.append_chio_receipt_with_pending_observation_and_timeout(
                    &receipt,
                    &observation,
                    self.append_budget,
                )?;
            } else {
                store.append_chio_receipt_with_timeout(&receipt, self.append_budget)?;
            }
        }
        let sequence = self.project(original, &receipt, body_ref)?;
        Ok(Some((receipt, sequence)))
    }

    fn resolve_submitted(
        &self,
        original: &RecoveryBinding,
        expected: &ReceiptIdentity,
    ) -> Result<Option<ChioReceipt>, KernelError> {
        if !original.matches_key(&expected.key) {
            return Err(RecoveryBinding::mismatch());
        }
        let store = self.store.as_ref().ok_or_else(|| {
            KernelError::Internal("unknown append has no authoritative receipt store".into())
        })?;
        store.flush_receipt_writes_with_timeout(self.append_budget)?;
        let receipt = store.load_retained_chio_receipt(&expected.id)?;
        let commitment = store.load_retained_chio_receipt_commitment(&expected.id)?;
        match (receipt, commitment) {
            (None, None) => Ok(None),
            (Some(receipt), Some(commitment)) => {
                let canonical = chio_core::canonical::canonical_json_bytes(&receipt)
                    .map_err(|error| KernelError::ReceiptSigningFailed(error.to_string()))?;
                // The commitment authenticates the exact envelope that was
                // stored. Its body must also match the verified submission.
                if receipt.id != expected.id
                    || original.verify_receipt(&receipt)? != expected.body_ref
                    || commitment.receipt_id != expected.id
                    || commitment.receipt_sha256 != sha256_hex(&canonical)
                    || !original.matches_key(&commitment.kernel_key)
                {
                    return Err(KernelError::Internal(
                        "retained receipt conflicts with submitted evidence".into(),
                    ));
                }
                Ok(Some(receipt))
            }
            _ => Err(KernelError::Internal(
                "retained receipt and commitment disagree".into(),
            )),
        }
    }

    fn flush_children(
        &self,
        original: &RecoveryBinding,
        children: &mut VecDeque<PendingChildReceipt>,
        unknown_child: &mut Option<UnknownChildAppend>,
    ) -> Result<(), KernelError> {
        while let Some(pending) = children.front_mut() {
            if let PendingChildReceipt::Unsigned(reserved) = pending {
                if unknown_child.is_some() {
                    return Err(KernelError::Internal(
                        "unknown child append lacks its signed evidence".into(),
                    ));
                }
                original.require_child(reserved.body())?;
                let now_ms = self.clock.read()?.unix_millis().get();
                // Retain signed evidence before any store or mirror callback.
                // A lost acknowledgement can never authorize another signature.
                self.cancellations.sign_child(pending, now_ms)?;
            }
            let PendingChildReceipt::Signed(child) = pending else {
                return Err(RecoveryBinding::mismatch());
            };
            let body_ref = original.verify_child(child)?;
            if let Some(unknown) = unknown_child.as_ref() {
                if unknown.receipt_id != child.id
                    || !original.matches_key(&unknown.kernel_key)
                    || unknown.body_ref != body_ref
                {
                    return Err(KernelError::Internal(
                        "unknown child append does not match retained queue".into(),
                    ));
                }
                let store = self.store.as_ref().ok_or_else(|| {
                    KernelError::Internal("unknown child append has no receipt store".into())
                })?;
                store.flush_receipt_writes_with_timeout(self.append_budget)?;
                if let Some(existing) = store.load_retained_child_receipt(&child.id)? {
                    if existing.id != unknown.receipt_id
                        || original.verify_child(&existing)? != unknown.body_ref
                    {
                        return Err(KernelError::Internal(
                            "retained child receipt conflicts with submitted evidence".into(),
                        ));
                    }
                    self.project_child(original, &existing, body_ref)?;
                    *unknown_child = None;
                    children.pop_front();
                    continue;
                }
                // This lookup covers complete retained history and follows a
                // completed write barrier. Unsupported stores never reach here.
                *unknown_child = None;
            }
            if let Some(store) = self.store.as_ref() {
                *unknown_child = Some(UnknownChildAppend {
                    receipt_id: child.id.clone(),
                    body_ref,
                    kernel_key: original.key().clone(),
                });
                store.append_child_receipt_with_timeout(child, self.append_budget)?;
            }
            // Keep submission identity through projection. A projection error
            // must not turn a committed child into a fresh append attempt.
            self.project_child(original, child, body_ref)?;
            *unknown_child = None;
            children.pop_front();
        }
        if unknown_child.is_some() {
            return Err(KernelError::Internal(
                "unknown child append is missing retained evidence".into(),
            ));
        }
        Ok(())
    }

    fn project_child(
        &self,
        original: &RecoveryBinding,
        receipt: &ChildRequestReceipt,
        body_ref: chio_core::Hash,
    ) -> Result<(), KernelError> {
        let mut log = self
            .child_log
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(existing) = log.iter().find(|existing| existing.id == receipt.id) {
            if original.verify_child(existing)? != body_ref {
                return Err(KernelError::Internal(
                    "local child receipt conflicts with durable evidence".into(),
                ));
            }
            return Ok(());
        }
        log.append(receipt.clone());
        Ok(())
    }

    fn project(
        &self,
        original: &RecoveryBinding,
        receipt: &ChioReceipt,
        body_ref: chio_core::Hash,
    ) -> Result<Option<u64>, KernelError> {
        let _projection = self.publication_sync.projection()?;
        let mut log = self.log.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(existing) = log.iter().find(|existing| existing.id == receipt.id) {
            if original.verify_receipt(existing)? != body_ref {
                return Err(KernelError::Internal(
                    "local receipt conflicts with durable evidence".into(),
                ));
            }
            return Ok(None);
        }
        log.append(receipt.clone());
        if self.trace_observer.is_none() {
            return Ok(None);
        }
        // Trace exhaustion cannot erase a committed terminal receipt.
        Ok(self
            .trace_sequence
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .ok()
            .map(|n| n + 1))
    }

    fn observe(&self, receipt: ChioReceipt, sequence: Option<u64>) {
        if let (Some(observer), Some(source_sequence)) = (&self.trace_observer, sequence) {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                observer.observe(RuntimeTraceEvent::ReceiptAppended {
                    source_sequence,
                    receipt: Box::new(receipt),
                });
            }));
            if result.is_err() {
                tracing::warn!(
                    source_sequence,
                    audit_fault = "post_effect_receipt_trace_observer_panicked",
                    "receipt committed but trace observer failed"
                );
            }
        }
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn shutdown_cannot_notify_before_the_worker_releases_its_wait_guard() {
        let queue = EvidenceQueue::empty_for_test();
        let records = queue.records.lock().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let stopping_queue = Arc::clone(&queue);
        let stopper = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            stopping_queue.request_stop();
            stopped_tx.send(()).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let early_stop = stopped_rx.recv_timeout(Duration::from_millis(100)).is_ok();
        drop(records);
        if !early_stop {
            stopped_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        stopper.join().unwrap();
        assert!(
            !early_stop,
            "shutdown notified before the worker could atomically enter its wait"
        );
        assert!(queue.stopping.load(Ordering::Acquire));
    }
}
