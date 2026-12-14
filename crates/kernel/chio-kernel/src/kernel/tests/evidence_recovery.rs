use super::*;
use crate::kernel::authorities::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use crate::kernel::effect_obligation::recovery::{
    PendingPostEffectEvidence, PendingPostEffectRecord, RecoveryBinding,
};
use crate::kernel::effect_obligation::{
    DischargeBinding, PostEffectInputs, PostEffectObligation, PostEffectPreparation,
};
use crate::kernel::receipt_identity::{with_identity_disposition, ReceiptTenant};
use crate::receipt_store::RetainedReceiptCommitment;
use chio_core::crypto::{AuthorityRole, KeyId, RoleSigner, Signer};
use chio_core::receipt::kinds::{
    BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core::receipt::signing::{ReceiptSigningHandle, CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

#[path = "evidence_recovery/body_identity.rs"]
mod body_identity;
#[path = "evidence_recovery/child_signing.rs"]
mod child_signing;

type CommitmentRead = Box<dyn FnOnce(&str, bool) + Send>;

#[derive(Default)]
struct StoreState {
    receipts: Mutex<Vec<ChioReceipt>>,
    commitments: Mutex<Vec<RetainedReceiptCommitment>>,
    children: Mutex<Vec<ChildRequestReceipt>>,
    child_append_calls: AtomicU64,
    child_read_calls: AtomicU64,
    commitment_read_calls: AtomicU64,
    append_calls: AtomicU64,
    lose_first_write: AtomicBool,
    after_commitment_read: Mutex<Option<CommitmentRead>>,
    barrier_open: AtomicBool,
    panic_after_append: AtomicBool,
}

struct RecoverableStore(Arc<StoreState>, PublicKey);

impl ReceiptStore for RecoverableStore {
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
        // Only the absent-prior case loses both the write and its acknowledgement.
        if self.0.lose_first_write.swap(false, Ordering::SeqCst) {
            self.0.append_calls.fetch_add(1, Ordering::SeqCst);
            return Err(ReceiptStoreError::Timeout {
                operation: "lost append acknowledgement".into(),
                timeout_ms: 1,
            });
        }
        // Commit to the exact original envelope before reporting the lost
        // acknowledgement. Readback never re-derives this from the lookup row.
        let canonical = chio_core::canonical::canonical_json_bytes(receipt)
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?;
        let mut commitments = self.0.commitments.lock().unwrap();
        let entry_seq = u64::try_from(commitments.len()).unwrap() + 1;
        commitments.push(RetainedReceiptCommitment {
            entry_seq,
            receipt_id: receipt.id.clone(),
            receipt_sha256: chio_core::crypto::sha256_hex(&canonical),
            kernel_key: self.1.clone(),
        });
        drop(commitments);
        self.0.receipts.lock().unwrap().push(receipt.clone());
        self.0.append_calls.fetch_add(1, Ordering::SeqCst);
        assert!(
            !self.0.panic_after_append.swap(false, Ordering::SeqCst),
            "append callback panic"
        );
        Err(ReceiptStoreError::Timeout {
            operation: "lost append acknowledgement".into(),
            timeout_ms: 1,
        })
    }

    fn append_child_receipt(&self, receipt: &ChildRequestReceipt) -> Result<(), ReceiptStoreError> {
        self.0.children.lock().unwrap().push(receipt.clone());
        self.0.child_append_calls.fetch_add(1, Ordering::SeqCst);
        Err(ReceiptStoreError::Timeout {
            operation: "lost child acknowledgement".into(),
            timeout_ms: 1,
        })
    }

    fn load_retained_child_receipt(
        &self,
        id: &str,
    ) -> Result<Option<ChildRequestReceipt>, ReceiptStoreError> {
        self.0.child_read_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .0
            .children
            .lock()
            .unwrap()
            .iter()
            .find(|child| child.id == id)
            .cloned())
    }

    fn flush_receipt_writes(&self) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        if self.0.barrier_open.load(Ordering::SeqCst) {
            Ok(ReceiptFlushReport::default())
        } else {
            Err(ReceiptStoreError::Timeout {
                operation: "controlled writer barrier".into(),
                timeout_ms: 1,
            })
        }
    }

    fn load_chio_receipt(&self, id: &str) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        Ok(self
            .0
            .receipts
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .cloned())
    }

    fn load_retained_chio_receipt_commitment(
        &self,
        id: &str,
    ) -> Result<Option<RetainedReceiptCommitment>, ReceiptStoreError> {
        let commitment = self
            .0
            .commitments
            .lock()
            .unwrap()
            .iter()
            .find(|entry| entry.receipt_id == id)
            .cloned();
        self.0.commitment_read_calls.fetch_add(1, Ordering::SeqCst);
        // Invoke once, after the read and outside the store's locks.
        let callback = self.0.after_commitment_read.lock().unwrap().take();
        if let Some(callback) = callback {
            callback(id, commitment.is_some());
        }
        Ok(commitment)
    }
}

const PARENT_ID: &str = "retained-evidence";
const SESSION: &str = "retained-session";
const TENANT: &str = "retained-tenant";

struct Evidence {
    original: RecoveryBinding,
    receipt: ChioReceipt,
}

struct DropFixture {
    snapshot: Arc<KernelAuthoritySnapshot>,
    slots: Arc<KernelAuthorities>,
    pin: PublicKey,
    subject: KeyId,
    request: ToolCallRequest,
}

fn fixture() -> (ChioKernel, Evidence, Arc<StoreState>) {
    fixture_with_backend(Arc::new(make_keypair()))
}

fn fixture_with_backend(backend: Arc<dyn Signer>) -> (ChioKernel, Evidence, Arc<StoreState>) {
    let (kernel, evidence, state, _) = fixture_parts(backend, &RecoveryPeers::new());
    (kernel, evidence, state)
}

fn drop_fixture(backend: Arc<dyn Signer>) -> (ChioKernel, DropFixture, Arc<StoreState>) {
    let (kernel, _, state, dispatch) = fixture_parts(backend, &RecoveryPeers::new());
    (kernel, dispatch, state)
}

// Hold every other role fixed when replacing only the Receipt signer.
struct RecoveryPeers {
    capability: Arc<Keypair>,
    dispatch: Arc<Keypair>,
    checkpoint: Arc<Keypair>,
}

impl RecoveryPeers {
    fn new() -> Self {
        Self {
            capability: Arc::new(make_keypair()),
            dispatch: Arc::new(make_keypair()),
            checkpoint: Arc::new(make_keypair()),
        }
    }

    fn with_receipt(&self, backend: Arc<dyn Signer>) -> Arc<KernelAuthorities> {
        Arc::new(
            KernelAuthorities::new(
                KernelAuthoritiesSpec {
                    receipt: RoleSigner::new(AuthorityRole::Receipt, backend),
                    capability: RoleSigner::new(AuthorityRole::Capability, self.capability.clone()),
                    dispatch: RoleSigner::new(AuthorityRole::Dispatch, self.dispatch.clone()),
                    checkpoint: Some(RoleSigner::new(
                        AuthorityRole::Checkpoint,
                        self.checkpoint.clone(),
                    )),
                    finding_pool: None,
                    exempt_dsse: None,
                },
                AuthorityProfile::Checkpointing,
            )
            .unwrap(),
        )
    }
}

// Storage tests use the pre-signed denial. A drop is a different request
// under the same preselected policy and never inherits that denial's body.
fn fixture_parts(
    backend: Arc<dyn Signer>,
    peers: &RecoveryPeers,
) -> (ChioKernel, Evidence, Arc<StoreState>, DropFixture) {
    let pin = backend.public_key().unwrap();
    let slots = peers.with_receipt(Arc::clone(&backend));
    let mut config = make_config();
    config.authorities = Arc::clone(&slots);
    let scope = make_scope(vec![
        make_grant("srv-0", "other"),
        make_grant("srv-a", "read_file"),
    ]);
    let issuer = config
        .authorities
        .key_id(AuthorityRole::Capability)
        .unwrap();
    assert!(config
        .capability_trust_roots
        .insert(issuer, scope_hash(&scope).unwrap())
        .is_none());
    let mut kernel = make_kernel(config);
    let agent = make_keypair();
    let subject = agent.public_key().id();
    let parent = make_operation_context(&SessionId::new(SESSION), PARENT_ID, &subject.to_hex());
    let snapshot = kernel.authority_snapshot();
    let capability = make_capability(&kernel, &agent, scope, 300);
    let request = make_request(PARENT_ID, &capability, "read_file", "srv-a");
    let verified = kernel
        .verify_capability_full_pre_admit(
            &snapshot,
            &request.capability,
            None,
            kernel.read_authority_time().unwrap().as_secs(),
        )
        .unwrap();
    assert_eq!(verified.issuer(), issuer);
    assert_eq!(verified.subject(), subject);
    assert!(request.capability.delegation_chain.is_empty());
    assert_eq!(request.agent_id, subject.to_hex());
    assert!(request.approval_token.is_none());
    assert!(request.approval_tokens.is_empty());
    assert!(request.threshold_approval_proposal.is_none());
    let matches = chio_kernel_core::scope::resolve_matching_grants(
        verified.scope(),
        &request.tool_name,
        &request.server_id,
        &request.arguments,
    )
    .unwrap();
    let [matched] = matches.as_slice() else {
        panic!("expected one authorized grant");
    };
    assert_eq!(matched.index, 1);
    let namespace = kernel
        .receipt_namespace_for_tenant(&snapshot, ReceiptTenant::Authenticated(TENANT))
        .unwrap();
    let action = ToolCallAction::from_parameters(request.arguments.clone()).unwrap();
    let admission = DischargeBinding {
        evaluation_id: uuid::Uuid::now_v7().to_string(),
        namespace: namespace.digest().as_str().to_owned(),
        request_id: request.request_id.clone(),
        operation_id: None,
        capability_id: verified.id().to_owned(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        policy_hash: kernel.policy_hash().to_owned(),
        parameter_hash: action.parameter_hash.clone(),
        grant_index: matched.index,
    };
    let original = RecoveryBinding::new(
        &snapshot,
        &verified,
        &request,
        Some(&parent),
        &admission,
        Some(TENANT.to_owned()),
    )
    .unwrap();
    assert_eq!(original.key().id(), pin.id());
    assert_eq!(original.key().as_bytes(), pin.as_bytes());

    let signer = RoleSigner::new(AuthorityRole::Receipt, backend);
    let evidence = signed_evidence(
        original,
        subject,
        issuer,
        verified.evaluated_at(),
        &admission,
        action,
        &signer,
    );
    let state = Arc::new(StoreState::default());
    kernel
        .set_receipt_store(Box::new(RecoverableStore(Arc::clone(&state), pin.clone())))
        .unwrap();
    let dispatch = DropFixture {
        snapshot,
        slots,
        pin,
        subject,
        request: make_request("retained-drop", &capability, "read_file", "srv-a"),
    };
    (kernel, evidence, state, dispatch)
}

fn signed_evidence(
    original: RecoveryBinding,
    subject: KeyId,
    issuer: KeyId,
    timestamp: u64,
    admission: &DischargeBinding,
    action: ToolCallAction,
    signer: &RoleSigner,
) -> Evidence {
    // Preserve the original denied decision as pre-signed storage evidence.
    // This fixture exercises verification, never a native denial issuer.
    let content = ReceiptSigningHandle::from_content(&serde_json::Value::Null).unwrap();
    let body = ChioReceiptBody {
        id: "post-effect-fixture".into(),
        timestamp,
        capability_id: admission.capability_id.clone(),
        tool_server: admission.server_id.clone(),
        tool_name: admission.tool_name.clone(),
        action,
        decision: Some(Decision::Deny {
            guard: "kernel".into(),
            reason: "post-effect fixture".into(),
        }),
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        content_hash: content.content_hash().to_owned(),
        policy_hash: admission.policy_hash.clone(),
        evidence: Vec::new(),
        metadata: with_identity_disposition(
            Some(serde_json::json!({
                "receipt_context": {
                    "request_id": admission.request_id,
                    "request_namespace_digest": admission.namespace,
                    "evaluation_id": admission.evaluation_id,
                },
                "attribution": {
                    "issuer_key": issuer.to_hex(),
                    "subject_key": subject.to_hex(),
                    "delegation_depth": 0,
                    "grant_index": admission.grant_index,
                },
            })),
            IdentityDisposition::Terminal,
        ),
        trust_level: TrustLevel::Mediated,
        tenant_id: Some(TENANT.to_owned()),
        signer: original.key().id(),
        subject: Some(subject),
    };
    assert_eq!(content.canonical_content(), b"null");
    assert_eq!(
        body.content_hash,
        chio_core::crypto::sha256_hex(content.canonical_content())
    );
    let receipt = ChioReceipt::sign_with_handle(body, signer, content).unwrap();
    original.verify_receipt(&receipt).unwrap();
    Evidence { original, receipt }
}

fn retain(kernel: &ChioKernel, evidence: Evidence) {
    let Evidence { original, receipt } = evidence;
    let mut slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap())
        .unwrap();
    slot.reserve_bytes(
        chio_core::canonical::canonical_json_bytes(&receipt)
            .unwrap()
            .len(),
    )
    .unwrap();
    kernel.buffer_post_effect_evidence(
        slot,
        PendingPostEffectRecord {
            original,
            evidence: PendingPostEffectEvidence::Signed { receipt },
            child_receipts: Vec::new(),
            unknown_child: None,
        },
    );
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "evidence recovery made no progress"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub(super) fn wait_for_post_effect_evidence(kernel: &ChioKernel) {
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
}

#[test]
fn valid_signatures_cannot_rebind_recovery_to_another_evaluation_tenant_subject_or_grant() {
    let backend = Arc::new(make_keypair());
    let (_kernel, evidence, state) = fixture_with_backend(backend.clone());
    let signer = RoleSigner::new(AuthorityRole::Receipt, backend);
    let body = evidence.receipt.body();
    // Signing consumes the input id as the nonce and replaces it with the
    // derived id. Restore the exact input so only the named field varies.
    let nonce = evidence
        .receipt
        .metadata
        .as_ref()
        .unwrap()
        .get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
        .and_then(serde_json::Value::as_str)
        .unwrap();
    assert_eq!(nonce, "post-effect-fixture");
    let resign = |mut candidate: ChioReceiptBody| {
        candidate.id = nonce.to_owned();
        ChioReceipt::sign_with_handle(
            candidate,
            &signer,
            ReceiptSigningHandle::from_content(&serde_json::Value::Null).unwrap(),
        )
        .unwrap()
    };
    let unchanged = resign(body.clone());
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(&unchanged.body()).unwrap(),
        chio_core::canonical::canonical_json_bytes(&body).unwrap()
    );
    assert!(unchanged.verify_signature(evidence.original.key()).unwrap());
    evidence.original.verify_receipt(&unchanged).unwrap();
    let mut evaluation = body.clone();
    evaluation.metadata.as_mut().unwrap()["receipt_context"]["evaluation_id"] =
        serde_json::json!("different-evaluation");
    let mut tenant = body.clone();
    tenant.tenant_id = Some("different-tenant".into());
    let mut subject = body.clone();
    subject.subject = Some(make_keypair().public_key().id());
    let mut grant = body;
    grant.metadata.as_mut().unwrap()["attribution"]["grant_index"] = serde_json::json!(0);
    for changed in [evaluation, tenant, subject, grant] {
        let other = resign(changed);
        assert_eq!(
            other
                .metadata
                .as_ref()
                .unwrap()
                .get(CHIO_RECEIPT_SIGNING_NONCE_METADATA_KEY)
                .and_then(serde_json::Value::as_str),
            Some(nonce)
        );
        assert_ne!(other.id, evidence.receipt.id);
        assert!(other.verify_signature(evidence.original.key()).unwrap());
        assert!(evidence.original.verify_receipt(&other).is_err());
    }
    evidence.original.verify_receipt(&evidence.receipt).unwrap();
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn unknown_append_recovers_while_idle_without_a_competing_receipt() {
    let (kernel, evidence, state) = fixture();
    let id = evidence.receipt.id.clone();
    let signed_bytes = chio_core::canonical::canonical_json_bytes(&evidence.receipt).unwrap();
    let original = kernel.authority_snapshot();
    let replacement = make_config();
    let next = kernel
        .reload_authorities(
            &original,
            Arc::clone(&replacement.authorities),
            &replacement.verify_only_keys,
            &replacement.capability_issuers,
            &replacement.capability_trust_roots,
        )
        .unwrap();
    assert_ne!(
        next.authorities().key_id(AuthorityRole::Receipt),
        Some(evidence.original.key().id())
    );
    retain(&kernel, evidence);
    wait_until(|| state.append_calls.load(Ordering::SeqCst) == 1);
    assert!(matches!(
        kernel.ensure_post_effect_evidence_latch_clear(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert!(matches!(
        kernel.acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap()),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.receipts.lock().unwrap().len(), 1);
    assert_eq!(kernel.receipt_log().get(0).unwrap().id, id);
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(kernel.receipt_log().get(0).unwrap()).unwrap(),
        signed_bytes
    );
}

#[test]
fn retained_evidence_outlives_kernel_teardown_and_releases_host_capacity() {
    let host = Arc::new(PostEffectEvidenceBudget::new(NonZeroUsize::new(1).unwrap()).unwrap());
    let (mut kernel, evidence, state) = fixture();
    kernel
        .set_post_effect_evidence_budget(Arc::clone(&host))
        .unwrap();
    let mut other = make_kernel(make_config());
    other.set_post_effect_evidence_budget(host).unwrap();
    retain(&kernel, evidence);
    wait_until(|| state.append_calls.load(Ordering::SeqCst) == 1);
    assert!(matches!(
        other.acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap()),
        Err(KernelError::PostEffectEvidenceCapacity)
    ));
    drop(kernel);
    assert!(matches!(
        other.acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap()),
        Err(KernelError::PostEffectEvidenceCapacity)
    ));
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_until(|| {
        other
            .acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap())
            .is_ok()
    });
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn receipt_store_replacement_cannot_abandon_retained_evidence() {
    let (mut kernel, evidence, state) = fixture();
    retain(&kernel, evidence);
    let replacement = Arc::new(StoreState::default());
    assert!(matches!(
        kernel.set_receipt_store(Box::new(RecoverableStore(Arc::clone(&replacement), make_keypair().public_key()))),
        Err(KernelError::Internal(reason))
            if reason == "cannot replace resources while post-effect evidence is retained"
    ));
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(replacement.append_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn an_outstanding_slot_can_handoff_after_kernel_teardown() {
    let (kernel, evidence, state) = fixture();
    let Evidence { original, receipt } = evidence;
    let bytes = chio_core::canonical::canonical_json_bytes(&receipt)
        .unwrap()
        .len();
    let slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(bytes).unwrap())
        .unwrap();
    drop(kernel);
    // The slot is an outstanding producer even while the recovery queue is empty.
    state.barrier_open.store(true, Ordering::SeqCst);
    slot.buffer(PendingPostEffectRecord {
        original,
        evidence: PendingPostEffectEvidence::Signed { receipt },
        child_receipts: Vec::new(),
        unknown_child: None,
    });
    wait_until(|| state.append_calls.load(Ordering::SeqCst) == 1);
    assert_eq!(state.receipts.lock().unwrap().len(), 1);
}

struct RecordingTrace(Arc<Mutex<Vec<u64>>>);

impl RuntimeTraceObserver for RecordingTrace {
    fn observe(&self, event: RuntimeTraceEvent) {
        if let RuntimeTraceEvent::ReceiptAppended {
            source_sequence, ..
        } = event
        {
            self.0.lock().unwrap().push(source_sequence);
        }
    }
}

#[test]
fn changing_observers_preserves_the_retained_evidence_sequence_epoch() {
    let (mut kernel, evidence, state) = fixture();
    let old = Arc::new(Mutex::new(Vec::new()));
    let new = Arc::new(Mutex::new(Vec::new()));
    kernel.set_runtime_trace_observer(Arc::new(RecordingTrace(Arc::clone(&old))));
    kernel.runtime_trace_sequence.store(7, Ordering::SeqCst);
    retain(&kernel, evidence);
    wait_until(|| state.append_calls.load(Ordering::SeqCst) == 1);
    kernel.set_runtime_trace_observer(Arc::new(RecordingTrace(Arc::clone(&new))));
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(*old.lock().unwrap(), vec![8]);
    assert!(new.lock().unwrap().is_empty());
    assert_eq!(kernel.runtime_trace_sequence.load(Ordering::SeqCst), 0);
}

#[test]
fn append_callback_panic_retains_identity_without_poisoning_kernel_locks() {
    let (kernel, evidence, state) = fixture();
    state.panic_after_append.store(true, Ordering::SeqCst);
    state.barrier_open.store(true, Ordering::SeqCst);
    retain(&kernel, evidence);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(kernel.receipt_log().len(), 1);
    assert!(kernel.publication_sync.receipts.write().is_ok());
    assert!(kernel.publication_sync.fence.write().is_ok());
}

#[test]
fn unknown_child_acknowledgement_recovers_its_mirror_without_a_parent_terminal() {
    let backend = Arc::new(make_keypair());
    let (kernel, evidence, state) = fixture_with_backend(backend.clone());
    let original = evidence.original;
    let signer = RoleSigner::new(AuthorityRole::Receipt, backend);
    let child = ChildRequestReceipt::sign(
        crate::ChildRequestReceiptBody {
            id: "retained-child".into(),
            timestamp: kernel.read_authority_time().unwrap().as_secs(),
            session_id: SessionId::new(SESSION),
            parent_request_id: RequestId::new(PARENT_ID),
            request_id: RequestId::new("retained-child-request"),
            operation_kind: OperationKind::CreateMessage,
            terminal_state: OperationTerminalState::Completed,
            outcome_hash: chio_core::crypto::sha256_hex(b"child outcome"),
            policy_hash: kernel.policy_hash().to_string(),
            metadata: None,
            kernel_key: original.key().clone(),
        },
        &signer,
    )
    .unwrap();
    original.verify_child(&child).unwrap();
    let bytes = chio_core::canonical::canonical_json_bytes(&child)
        .unwrap()
        .len();
    let slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(bytes).unwrap())
        .unwrap();
    slot.buffer(PendingPostEffectRecord {
        original,
        evidence: PendingPostEffectEvidence::ChildrenOnly,
        child_receipts: vec![
            crate::kernel::effect_obligation::recovery::PendingChildReceipt::Signed(child.clone()),
        ],
        unknown_child: None,
    });
    wait_until(|| state.child_append_calls.load(Ordering::SeqCst) == 1);
    assert!(kernel.child_receipt_log().is_empty());
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(state.child_append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(kernel.child_receipt_log().get(0).unwrap().id, child.id);
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(kernel.child_receipt_log().get(0).unwrap())
            .unwrap(),
        chio_core::canonical::canonical_json_bytes(&child).unwrap()
    );
    assert_eq!(kernel.child_receipt_log().len(), 1);
    assert!(kernel.receipt_log().is_empty());
}

// Arm the failure only after entering the verified obligation. Dropping
// its owner hands the reserved slot and the original inputs to the worker.
fn retain_unsigned<T>(
    kernel: &ChioKernel,
    dispatch: &DropFixture,
    before_drop: impl FnOnce() -> T,
) -> (String, T) {
    with_post_effect_inputs(kernel, dispatch, |owner, inputs| {
        let obligation = PostEffectObligation::enter(owner, inputs)
            .unwrap_or_else(|_| panic!("verified ordinary dispatch"));
        let transition = before_drop();
        drop(obligation);
        transition
    })
}

fn with_post_effect_inputs<T>(
    kernel: &ChioKernel,
    dispatch: &DropFixture,
    finish: impl for<'a> FnOnce(&'a ChioKernel, PostEffectInputs<'a>) -> T,
) -> (String, T) {
    block_on_async_tool_dispatch(scope_async_receipt_context(async {
        let snapshot = &dispatch.snapshot;
        let request = &dispatch.request;
        let tenant = ReceiptTenant::Authenticated(TENANT);
        let evaluation_id = current_receipt_evaluation_scope_key().unwrap();
        let now = kernel.read_authority_time()?;
        let verified = kernel
            .verify_capability_full_pre_admit(snapshot, &request.capability, None, now.as_secs())
            .map_err(KernelError::Internal)?;
        assert_eq!(verified.subject(), dispatch.subject);
        assert!(verified.matches_verified_token_body(&request.capability));
        assert!(snapshot.matches_active_key(AuthorityRole::Receipt, &dispatch.pin));
        crate::check_subject_binding(&request.capability, &request.agent_id)?;
        let matching = crate::resolve_required_matching_grants(
            &request.capability,
            &request.tool_name,
            &request.server_id,
            &request.arguments,
            request.model_metadata.as_ref(),
        )?;
        let [grant] = matching.as_slice() else {
            panic!("expected one authorized grant");
        };
        assert_eq!(grant.index, 1);
        let mut credentials = kernel.reserve_dispatch_credentials(
            snapshot,
            request,
            &request.capability,
            false,
            now.as_secs(),
            false,
        )?;
        credentials.retain_if_dropped()?;
        let budget = PreExecutionBudgetMutation::None;
        let evidence = crate::kernel::PreInvocationGuardOutput::default();
        let prepared = kernel.prepare_post_effect(PostEffectPreparation {
            snapshot,
            tenant,
            verified: &verified,
            parent: None,
            security_context: None,
            session_id: None,
            request,
            matched_grant_index: grant.index,
            budget: &budget,
            payment: None,
            metadata: &None,
            evidence: &evidence,
            validated_governed_admission: None,
            admission: None,
            evaluation_started_at: now.get(),
        })?;
        let transition = finish(
            kernel,
            PostEffectInputs {
                snapshot,
                tenant,
                verified: &verified,
                request,
                matched_grant_index: grant.index,
                budget,
                payment: None,
                metadata: None,
                evidence,
                validated_governed_admission: None,
                admission: None,
                return_context: None,
                credentials,
                security_outcome: None,
                security_lifecycle: None,
                finding: Default::default(),
                security_context: None,
                parent_context: None,
                prepared,
            },
        );
        Ok((evaluation_id, transition))
    }))
    .unwrap()
}

fn assert_recovered_drop(kernel: &ChioKernel, dispatch: &DropFixture, evaluation_id: &str) {
    assert_recovered_cancellation(
        kernel,
        dispatch,
        evaluation_id,
        "CHIO-KERNEL-POST-EFFECT-DROP",
    );
}

fn assert_recovered_cancellation(
    kernel: &ChioKernel,
    dispatch: &DropFixture,
    evaluation_id: &str,
    expected_code: &str,
) {
    let receipts = kernel.receipt_log();
    assert_eq!(receipts.len(), 1);
    let receipt = receipts.get(0).unwrap();
    assert!(receipt.is_cancelled());
    assert_eq!(receipt.capability_id, dispatch.request.capability.id);
    assert_eq!(receipt.tenant_id.as_deref(), Some(TENANT));
    assert_eq!(receipt.content_hash, chio_core::crypto::sha256_hex(b"null"));
    assert!(receipt
        .verify_signature_for_subject(&dispatch.pin, &dispatch.subject)
        .unwrap());
    let metadata = receipt.metadata.as_ref().unwrap();
    let namespace = kernel
        .receipt_namespace_for_tenant(&dispatch.snapshot, ReceiptTenant::Authenticated(TENANT))
        .unwrap();
    assert_eq!(
        metadata
            .pointer("/receipt_context/request_namespace_digest")
            .and_then(serde_json::Value::as_str),
        Some(namespace.digest().as_str())
    );
    assert_eq!(
        metadata
            .pointer("/chio_runtime/post_effect_fault/code")
            .and_then(serde_json::Value::as_str),
        Some(expected_code)
    );
    assert_eq!(
        metadata
            .pointer("/receipt_context/request_id")
            .and_then(serde_json::Value::as_str),
        Some(dispatch.request.request_id.as_str())
    );
    assert_eq!(
        metadata
            .pointer("/receipt_context/evaluation_id")
            .and_then(serde_json::Value::as_str),
        Some(evaluation_id)
    );
    assert_eq!(
        metadata
            .pointer("/attribution/grant_index")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
}

struct RecoveringClock {
    reading: chio_security_types::clock::ClockReading,
    ready: AtomicBool,
    reads: AtomicU64,
}

impl chio_security_types::clock::Clock for RecoveringClock {
    fn read(
        &self,
    ) -> Result<chio_security_types::clock::ClockReading, chio_security_types::clock::ClockError>
    {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.ready.load(Ordering::SeqCst) {
            Ok(self.reading)
        } else {
            Err(chio_security_types::clock::ClockError::Unavailable)
        }
    }
}

#[test]
fn unavailable_clock_retains_unsigned_fault_until_idle_recovery() {
    let (mut kernel, dispatch, state) = drop_fixture(Arc::new(make_keypair()));
    let clock = Arc::new(RecoveringClock {
        reading: kernel.authority_clock_reading().unwrap(),
        ready: AtomicBool::new(true),
        reads: AtomicU64::new(0),
    });
    kernel.clock = clock.clone();
    state.barrier_open.store(true, Ordering::SeqCst);
    let (evaluation_id, reads_before_outage) = retain_unsigned(&kernel, &dispatch, || {
        let reads = clock.reads.load(Ordering::SeqCst);
        clock.ready.store(false, Ordering::SeqCst);
        reads
    });
    wait_until(|| clock.reads.load(Ordering::SeqCst) > reads_before_outage);
    assert!(matches!(
        kernel.await_post_effect_evidence(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        kernel.ensure_post_effect_evidence_latch_clear(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    clock.ready.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_recovered_drop(&kernel, &dispatch, &evaluation_id);
}

struct RecoveringSigner {
    backend: Arc<dyn chio_core::crypto::Signer>,
    ready: AtomicBool,
    calls: AtomicU64,
}

fn counting_signer() -> Arc<RecoveringSigner> {
    Arc::new(RecoveringSigner {
        backend: Arc::new(make_keypair()),
        ready: AtomicBool::new(true),
        calls: AtomicU64::new(0),
    })
}

impl chio_core::crypto::Signer for RecoveringSigner {
    fn public_key(&self) -> chio_core::error::Result<PublicKey> {
        self.backend.public_key()
    }
    fn sign(
        &self,
        bytes: chio_core::crypto::SigningMessage<'_>,
    ) -> Result<chio_core::crypto::SigningOutcome, chio_core::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.ready.load(Ordering::SeqCst) {
            self.backend.sign(bytes)
        } else {
            Err(chio_core::Error::InvalidSignature(
                "signing temporarily unavailable".into(),
            ))
        }
    }
}

#[test]
fn unavailable_signer_retains_unsigned_fault_until_idle_recovery() {
    let signer = Arc::new(RecoveringSigner {
        backend: Arc::new(make_keypair()),
        ready: AtomicBool::new(true),
        calls: AtomicU64::new(0),
    });
    let (kernel, dispatch, state) = drop_fixture(signer.clone());
    state.barrier_open.store(true, Ordering::SeqCst);
    let (evaluation_id, calls_before_outage) = retain_unsigned(&kernel, &dispatch, || {
        let calls = signer.calls.load(Ordering::SeqCst);
        assert!(calls > 0);
        signer.ready.store(false, Ordering::SeqCst);
        calls
    });
    wait_until(|| signer.calls.load(Ordering::SeqCst) > calls_before_outage);
    assert!(matches!(
        kernel.await_post_effect_evidence(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        kernel.ensure_post_effect_evidence_latch_clear(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    signer.ready.store(true, Ordering::SeqCst);
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_recovered_drop(&kernel, &dispatch, &evaluation_id);
}

#[test]
fn unsigned_fault_waits_for_original_receipt_slot_across_rotation() {
    use chio_core_types::crypto::{KeySet, RoleKeyResolver};
    use std::collections::BTreeMap;

    let original = counting_signer();
    let replacement = counting_signer();
    let peers = RecoveryPeers::new();
    let (kernel, _, state, dispatch) = fixture_parts(original.clone(), &peers);
    let candidate = peers.with_receipt(replacement.clone());
    let replacement_pin = replacement.public_key().unwrap();
    assert_ne!(replacement_pin.id(), dispatch.pin.id());
    let history = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([dispatch.pin.clone()]).unwrap(),
    )]);
    let roots = dispatch.snapshot.capability_trust_roots();
    let before = original.calls.load(Ordering::SeqCst);
    state.barrier_open.store(true, Ordering::SeqCst);
    let (evaluation_id, rotated) = retain_unsigned(&kernel, &dispatch, || {
        kernel
            .reload_authorities(
                &dispatch.snapshot,
                candidate,
                &history,
                &KeySet::default(),
                roots,
            )
            .unwrap()
    });

    // Wait for a failed flush, not just a queued record. Restore the original
    // slots before checking the observations so recovery can finish normally.
    let first = kernel.await_post_effect_evidence();
    let old_calls = original.calls.load(Ordering::SeqCst);
    let new_calls = replacement.calls.load(Ordering::SeqCst);
    let appends = state.append_calls.load(Ordering::SeqCst);
    let restored = kernel
        .reload_authorities(
            &rotated,
            Arc::clone(&dispatch.slots),
            &BTreeMap::new(),
            &KeySet::default(),
            roots,
        )
        .unwrap();
    assert!(rotated.matches_active_key(AuthorityRole::Receipt, &replacement_pin));
    assert!(!rotated.matches_active_key(AuthorityRole::Receipt, &dispatch.pin));
    let historical = rotated
        .resolve(AuthorityRole::Receipt, &dispatch.pin.id())
        .unwrap();
    assert_eq!(historical.as_bytes(), dispatch.pin.as_bytes());
    assert!(matches!(
        first,
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(old_calls, before);
    assert_eq!(new_calls, 0);
    assert_eq!(appends, 0);
    assert!(restored.matches_active_key(AuthorityRole::Receipt, &dispatch.pin));
    wait_for_post_effect_evidence(&kernel);
    assert_eq!(original.calls.load(Ordering::SeqCst), before + 1);
    assert_eq!(replacement.calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_recovered_drop(&kernel, &dispatch, &evaluation_id);
}

// Submit a pre-signed terminal for this exact evaluation. Only the entered
// obligation owns cancellation authority. The separate verification binding
// checks the fixture's denial before the real commit and failure handoff.
fn submit_unknown_terminal(
    kernel: &ChioKernel,
    dispatch: &DropFixture,
    signer: &Arc<RecoveringSigner>,
) -> (String, ChioReceipt) {
    use crate::kernel::responses::{PreparedResponse, ReceiptRecordMode};

    with_post_effect_inputs(kernel, dispatch, |owner, inputs| {
        let admission = inputs.prepared.ordinary_binding().unwrap().clone();
        let verified = inputs.verified;
        let request = inputs.request;
        let original = RecoveryBinding::new(
            inputs.snapshot,
            verified,
            request,
            inputs.parent_context,
            &admission,
            Some(TENANT.to_owned()),
        )
        .unwrap();
        assert_eq!(original.key().as_bytes(), dispatch.pin.as_bytes());
        let obligation = PostEffectObligation::enter(owner, inputs)
            .unwrap_or_else(|_| panic!("verified ordinary dispatch"));
        let receipt = signed_evidence(
            original,
            verified.subject(),
            verified.issuer(),
            verified.evaluated_at(),
            &admission,
            ToolCallAction::from_parameters(request.arguments.clone()).unwrap(),
            &RoleSigner::new(AuthorityRole::Receipt, signer.clone()),
        )
        .receipt;
        let Some(Decision::Deny { reason, .. }) = &receipt.decision else {
            panic!("expected the signed terminal denial");
        };
        let prepared = PreparedResponse::terminal(
            ToolCallResponse {
                request_id: request.request_id.clone(),
                verdict: Verdict::Deny,
                output: None,
                reason: Some(reason.clone()),
                terminal_state: OperationTerminalState::Completed,
                receipt: receipt.clone(),
                execution_nonce: None,
                denial_code: None,
            },
            ReceiptRecordMode::WithFederation,
        );
        let Err(KernelError::ReceiptAppendOutcomeUnknown { receipt_id, source }) =
            obligation.commit_terminal_for_test(prepared).deliver()
        else {
            panic!("the prior terminal must reach an uncertain append");
        };
        assert_eq!(receipt_id, receipt.id);
        assert!(matches!(
            *source,
            KernelError::ReceiptPersistence(ReceiptStoreError::Timeout {
                operation,
                timeout_ms: 1,
            }) if operation == "lost append acknowledgement"
        ));
        receipt
    })
}

fn assert_only_retained_terminal(state: &StoreState, receipt: &ChioReceipt) {
    let canonical = chio_core::canonical::canonical_json_bytes(receipt).unwrap();
    let retained = state.receipts.lock().unwrap();
    let [stored] = retained.as_slice() else {
        panic!("expected exactly one retained terminal");
    };
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(stored).unwrap(),
        canonical
    );
    drop(retained);
    let commitments = state.commitments.lock().unwrap();
    let [commitment] = commitments.as_slice() else {
        panic!("expected exactly one terminal commitment");
    };
    assert_eq!(commitment.receipt_id, receipt.id);
    assert_eq!(
        commitment.receipt_sha256,
        chio_core::crypto::sha256_hex(&canonical)
    );
}

#[test]
fn unknown_terminal_found_on_readback_never_signs_its_cancellation() {
    let original = counting_signer();
    let (kernel, dispatch, state) = drop_fixture(original.clone());
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    *state.after_commitment_read.lock().unwrap() = Some(Box::new(move |id, present| {
        sent.send((id.to_owned(), present)).unwrap();
    }));
    let before = original.calls.load(Ordering::SeqCst);
    let (_, prior) = submit_unknown_terminal(&kernel, &dispatch, &original);
    let first = kernel.await_post_effect_evidence();
    let calls = original.calls.load(Ordering::SeqCst);
    let projected = kernel.receipt_log().len();
    state.barrier_open.store(true, Ordering::SeqCst);
    wait_for_post_effect_evidence(&kernel);

    assert!(matches!(
        first,
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(calls, before + 1); // Only the submitted denial.
    assert_eq!(projected, 0);
    assert_eq!(original.calls.load(Ordering::SeqCst), calls);
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(received.try_recv().unwrap(), (prior.id.clone(), true));
    assert_only_retained_terminal(&state, &prior);
    let receipts = kernel.receipt_log();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        chio_core::canonical::canonical_json_bytes(receipts.get(0).unwrap()).unwrap(),
        chio_core::canonical::canonical_json_bytes(&prior).unwrap()
    );
}

#[test]
fn unknown_terminal_absent_on_readback_waits_for_original_slot_after_callback_rotation() {
    use chio_core_types::crypto::{KeySet, RoleKeyResolver};
    use std::collections::BTreeMap;

    let original = counting_signer();
    let replacement = counting_signer();
    let peers = RecoveryPeers::new();
    let (kernel, _, state, dispatch) = fixture_parts(original.clone(), &peers);
    let kernel = Arc::new(kernel);
    let weak = Arc::downgrade(&kernel);
    let selected = Arc::clone(&dispatch.snapshot);
    let candidate = peers.with_receipt(replacement.clone());
    let replacement_pin = replacement.public_key().unwrap();
    assert_ne!(replacement_pin.id(), dispatch.pin.id());
    let history = BTreeMap::from([(
        AuthorityRole::Receipt,
        KeySet::from_untrusted_keys([dispatch.pin.clone()]).unwrap(),
    )]);
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    // Rotate *inside* readback, after the commit lookup and before the
    // worker can try the prepared cancellation. The old key still verifies.
    *state.after_commitment_read.lock().unwrap() = Some(Box::new(move |id, present| {
        let rotated = weak
            .upgrade()
            .unwrap()
            .reload_authorities(
                &selected,
                candidate,
                &history,
                &KeySet::default(),
                selected.capability_trust_roots(),
            )
            .unwrap();
        sent.send((id.to_owned(), present, rotated)).unwrap();
    }));
    state.lose_first_write.store(true, Ordering::SeqCst);
    let before = original.calls.load(Ordering::SeqCst);
    let (evaluation_id, prior) = submit_unknown_terminal(&kernel, &dispatch, &original);
    state.barrier_open.store(true, Ordering::SeqCst);
    let (id, present, rotated) = received.recv_timeout(Duration::from_secs(5)).unwrap();
    let first = kernel.await_post_effect_evidence();
    let old_calls = original.calls.load(Ordering::SeqCst);
    let new_calls = replacement.calls.load(Ordering::SeqCst);
    let appends = state.append_calls.load(Ordering::SeqCst);
    let retained = state.receipts.lock().unwrap().len();
    let projected = kernel.receipt_log().len();
    let restored = kernel
        .reload_authorities(
            &rotated,
            Arc::clone(&dispatch.slots),
            &BTreeMap::new(),
            &KeySet::default(),
            dispatch.snapshot.capability_trust_roots(),
        )
        .unwrap();
    assert_eq!(id, prior.id);
    assert!(!present);
    assert!(rotated.matches_active_key(AuthorityRole::Receipt, &replacement_pin));
    assert!(!rotated.matches_active_key(AuthorityRole::Receipt, &dispatch.pin));
    let historical = rotated
        .resolve(AuthorityRole::Receipt, &dispatch.pin.id())
        .unwrap();
    assert_eq!(historical.as_bytes(), dispatch.pin.as_bytes());
    assert!(matches!(
        first,
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    assert_eq!(old_calls, before + 1); // Only the submitted denial.
    assert_eq!(new_calls, 0);
    assert_eq!(appends, 1);
    assert_eq!(retained, 0);
    assert_eq!(projected, 0);
    assert!(restored.matches_active_key(AuthorityRole::Receipt, &dispatch.pin));
    wait_for_post_effect_evidence(&kernel);
    assert_eq!(original.calls.load(Ordering::SeqCst), old_calls + 1);
    assert_eq!(replacement.calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 2);
    assert_recovered_cancellation(
        &kernel,
        &dispatch,
        &evaluation_id,
        "CHIO-KERNEL-RECEIPT-APPEND-OUTCOME-UNKNOWN",
    );
    let receipts = kernel.receipt_log();
    let cancellation = receipts.get(0).unwrap();
    assert_ne!(cancellation.id, prior.id);
    assert_only_retained_terminal(&state, cancellation);
    let metadata = cancellation.metadata.as_ref().unwrap();
    assert_eq!(
        metadata
            .pointer("/chio_runtime/post_effect_fault/step")
            .and_then(serde_json::Value::as_str),
        Some("append")
    );
    assert_eq!(
        metadata
            .pointer("/chio_runtime/post_effect_fault/original_receipt_id")
            .and_then(serde_json::Value::as_str),
        Some(prior.id.as_str())
    );
}

#[test]
fn unsigned_child_survives_clock_outage_and_kernel_teardown() {
    use crate::kernel::effect_obligation::recovery::PendingChildReceipt;
    let (mut kernel, evidence, state) = fixture();
    let original = evidence.original;
    let pin = original.key().clone();
    let clock = Arc::new(RecoveringClock {
        reading: kernel.authority_clock_reading().unwrap(),
        ready: AtomicBool::new(false),
        reads: AtomicU64::new(0),
    });
    kernel.clock = clock.clone();
    let body = crate::ChildRequestReceiptBody {
        id: "unsigned-retained-child".into(),
        timestamp: 0,
        session_id: SessionId::new(SESSION),
        parent_request_id: RequestId::new(PARENT_ID),
        request_id: RequestId::new("retained-child-request"),
        operation_kind: OperationKind::CreateMessage,
        terminal_state: OperationTerminalState::Completed,
        outcome_hash: chio_core::crypto::sha256_hex(b"completed child outcome"),
        policy_hash: kernel.policy_hash().to_string(),
        metadata: None,
        kernel_key: pin.clone(),
    };
    let encoded = chio_core::canonical::canonical_json_bytes(&body)
        .unwrap()
        .len();
    let slot = kernel
        .acquire_post_effect_evidence_slot(
            NonZeroUsize::new(
                crate::kernel::nested_flow_bridge::child_evidence_bytes(encoded + 16).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    slot.buffer(PendingPostEffectRecord {
        original,
        evidence: PendingPostEffectEvidence::ChildrenOnly,
        child_receipts: vec![PendingChildReceipt::for_test(
            &kernel.authority_snapshot(),
            body.clone(),
            0,
        )
        .unwrap()],
        unknown_child: None,
    });
    wait_until(|| clock.reads.load(Ordering::SeqCst) > 0);
    assert_eq!(state.child_append_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        kernel.ensure_post_effect_evidence_latch_clear(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    let child_log = Arc::clone(&kernel.child_receipt_log);
    drop(kernel);
    state.barrier_open.store(true, Ordering::SeqCst);
    clock.ready.store(true, Ordering::SeqCst);
    wait_until(|| child_log.lock().unwrap().len() == 1);
    let child = child_log.lock().unwrap().get(0).unwrap().clone();
    assert_eq!(child.id, body.id);
    assert_eq!(child.outcome_hash, body.outcome_hash);
    assert_eq!(child.terminal_state, OperationTerminalState::Completed);
    assert!(child.timestamp > 0);
    assert!(child.verify_signature(&pin).unwrap());
    assert_eq!(state.child_append_calls.load(Ordering::SeqCst), 1);
    assert!(state.receipts.lock().unwrap().is_empty());
}

struct LockInspectingSigner {
    backend: Arc<dyn chio_core::crypto::Signer>,
    kernel: Mutex<std::sync::Weak<ChioKernel>>,
    lock_held: AtomicBool,
    reads: AtomicU64,
}

impl chio_core::crypto::Signer for LockInspectingSigner {
    fn public_key(&self) -> chio_core::error::Result<PublicKey> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if let Some(kernel) = self.kernel.lock().unwrap().upgrade() {
            self.lock_held.store(
                kernel.post_effect_evidence.try_lock().is_err(),
                Ordering::SeqCst,
            );
        }
        self.backend.public_key()
    }
    fn sign(
        &self,
        bytes: chio_core::crypto::SigningMessage<'_>,
    ) -> Result<chio_core::crypto::SigningOutcome, chio_core::Error> {
        self.backend.sign(bytes)
    }
}

#[test]
fn evidence_resource_selection_does_not_hold_control_lock_during_signer_callback() {
    let signer = Arc::new(LockInspectingSigner {
        backend: Arc::new(make_keypair()),
        kernel: Mutex::new(std::sync::Weak::new()),
        lock_held: AtomicBool::new(false),
        reads: AtomicU64::new(0),
    });
    let (kernel, _, _) = fixture_with_backend(signer.clone());
    let reads = signer.reads.load(Ordering::SeqCst);
    assert!(reads > 0);
    let kernel = Arc::new(kernel);
    *signer.kernel.lock().unwrap() = Arc::downgrade(&kernel);
    let slot = kernel
        .acquire_post_effect_evidence_slot(NonZeroUsize::new(1).unwrap())
        .unwrap();
    assert!(!signer.lock_held.load(Ordering::SeqCst));
    assert_eq!(signer.reads.load(Ordering::SeqCst), reads);
    drop(slot);
}

struct OncePanickingClock {
    panics: AtomicBool,
    reading: chio_security_types::clock::ClockReading,
}
impl chio_security_types::clock::Clock for OncePanickingClock {
    fn read(
        &self,
    ) -> Result<chio_security_types::clock::ClockReading, chio_security_types::clock::ClockError>
    {
        assert!(
            !self.panics.swap(false, Ordering::SeqCst),
            "transient clock callback panic"
        );
        Ok(self.reading)
    }
}

#[test]
fn clock_callback_panic_does_not_poison_recovery_authority_fence() {
    let (mut kernel, dispatch, state) = drop_fixture(Arc::new(make_keypair()));
    let clock = Arc::new(OncePanickingClock {
        panics: AtomicBool::new(false),
        reading: kernel.authority_clock_reading().unwrap(),
    });
    kernel.clock = clock.clone();
    state.barrier_open.store(true, Ordering::SeqCst);
    let (evaluation_id, ()) = retain_unsigned(&kernel, &dispatch, || {
        clock.panics.store(true, Ordering::SeqCst);
    });
    wait_until(|| kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert!(!clock.panics.load(Ordering::SeqCst));
    assert!(kernel.read_authority_time().is_ok());
    assert_eq!(state.append_calls.load(Ordering::SeqCst), 1);
    assert_recovered_drop(&kernel, &dispatch, &evaluation_id);
}

#[test]
fn awaiting_retained_evidence_reports_a_failed_flush_then_returns_after_persistence() {
    let (kernel, evidence, state) = fixture();
    let id = evidence.receipt.id.clone();
    retain(&kernel, evidence);
    assert!(matches!(
        kernel.await_post_effect_evidence(),
        Err(KernelError::PostEffectEvidencePending { buffered: 1 })
    ));
    state.barrier_open.store(true, Ordering::SeqCst);
    let mut outcome = kernel.await_post_effect_evidence();
    while matches!(outcome, Err(KernelError::PostEffectEvidencePending { .. })) {
        outcome = kernel.await_post_effect_evidence();
    }
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(kernel.ensure_post_effect_evidence_latch_clear().is_ok());
    assert_eq!(kernel.receipt_log().get(0).unwrap().id, id);
}
