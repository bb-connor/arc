use super::*;
use crate::kernel::evaluation::EvaluationAuthority;
use crate::kernel::authorities::KernelAuthoritySnapshot;
use chio_core_types::crypto::{AuthorityRole, RoleKeyResolver};
use chio_core_types::receipt::authoritative_spend::PresentedNonceView;

fn selected_receipt_key(snapshot: &KernelAuthoritySnapshot) -> PublicKey {
    let id = snapshot
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .expect("installed Receipt slot");
    let key = snapshot
        .resolve(AuthorityRole::Receipt, &id)
        .expect("selected Receipt key");
    assert_eq!(key.id(), id);
    assert_ne!(id, snapshot.dispatch_id());
    key
}

fn assert_receipt_authority(
    receipt: &ChioReceipt,
    snapshot: &KernelAuthoritySnapshot,
) -> chio_core_types::Result<()> {
    let key = selected_receipt_key(snapshot);
    assert_eq!(receipt.signer, key.id());
    assert!(receipt.verify_signature(&key)?);
    assert!(matches!(
        receipt.verify_signature(snapshot.dispatch_key()),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
    Ok(())
}

pub(super) fn assert_nonce_authority(
    nonce: &crate::execution_nonce::SignedExecutionNonce,
    snapshot: &KernelAuthoritySnapshot,
) {
    let dispatch = snapshot.dispatch_key();
    assert_eq!(dispatch.id(), snapshot.dispatch_id());
    assert!(nonce.verify_signed_by(dispatch));
    assert!(!nonce.verify_signed_by(&selected_receipt_key(snapshot)));
}

struct RevocationWindowServer {
    id: String,
    tools: Vec<String>,
    started: std::sync::Arc<tokio::sync::Notify>,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
    release_notify: std::sync::Arc<tokio::sync::Notify>,
    invocations: std::sync::Arc<AtomicU64>,
}

pub(super) struct PausingRevocationReadStore {
    pub(super) revoked: AtomicBool,
    pub(super) pause_next_read: AtomicBool,
    pub(super) read_observed: mpsc::SyncSender<()>,
    pub(super) release_read: Mutex<mpsc::Receiver<()>>,
}

impl RevocationStore for PausingRevocationReadStore {
    fn is_revoked(&self, _capability_id: &str) -> Result<bool, RevocationStoreError> {
        let observed = self.revoked.load(Ordering::SeqCst);
        if self.pause_next_read.swap(false, Ordering::SeqCst) {
            self.read_observed.send(()).map_err(|error| {
                RevocationStoreError::Sync(format!(
                    "publish paused revocation read observation: {error}"
                ))
            })?;
            self.release_read
                .lock()
                .map_err(|_| {
                    RevocationStoreError::Sync(
                        "paused revocation read release lock poisoned".to_string(),
                    )
                })?
                .recv()
                .map_err(|error| {
                    RevocationStoreError::Sync(format!(
                        "receive paused revocation read release: {error}"
                    ))
                })?;
        }
        Ok(observed)
    }

    fn revoke(&self, _capability_id: &str) -> Result<bool, RevocationStoreError> {
        Ok(!self.revoked.swap(true, Ordering::SeqCst))
    }
}

struct PanickingDispatchExecutionNonceStore {
    inner: InMemoryExecutionNonceStore,
    panic_during_reserve: bool,
    panic_during_rollback: bool,
    reserve_calls: std::sync::Arc<AtomicU64>,
    rollback_calls: std::sync::Arc<AtomicU64>,
}

struct RecordingExecutionNonceStore {
    inner: InMemoryExecutionNonceStore,
    reserve_calls: std::sync::Arc<AtomicU64>,
}

#[derive(Clone, Copy)]
pub(super) enum PostDispatchApprovalCommitFailure {
    OwnershipLost,
    StoreError,
}

struct PostDispatchFailingApprovalReplayStore {
    failure: PostDispatchApprovalCommitFailure,
}

impl GovernedApprovalReplayStore for PostDispatchFailingApprovalReplayStore {
    fn reserve_for_dispatch(
        &self,
        _subject_id: &str,
        _request_id: &str,
        _intent_hash: &str,
        _expires_at: u64,
        _reservation_id: &str,
    ) -> Result<bool, KernelError> {
        Ok(true)
    }

    fn commit_dispatch_reservation(
        &self,
        _subject_id: &str,
        _request_id: &str,
        _intent_hash: &str,
        _reservation_id: &str,
    ) -> Result<bool, KernelError> {
        match self.failure {
            PostDispatchApprovalCommitFailure::OwnershipLost => Ok(false),
            PostDispatchApprovalCommitFailure::StoreError => {
                Err(KernelError::GovernedTransactionDenied(
                    "injected post-dispatch approval commit failure".to_string(),
                ))
            }
        }
    }

    fn rollback_dispatch_reservation(
        &self,
        _subject_id: &str,
        _request_id: &str,
        _intent_hash: &str,
        _reservation_id: &str,
    ) -> Result<bool, KernelError> {
        Ok(true)
    }
}

pub(super) struct CountingDispatchServer {
    pub(super) id: String,
    pub(super) tool: String,
    pub(super) invocations: std::sync::Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl ToolServerConnection for CountingDispatchServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        vec![self.tool.clone()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"status": "completed"}))
    }
}

pub(super) struct PostDispatchApprovalCommitFixture {
    pub(super) approver: Keypair,
    snapshot: Arc<KernelAuthoritySnapshot>,
    pub(super) kernel: ChioKernel,
    agent: Keypair,
    capability: CapabilityToken,
    pub(super) request: ToolCallRequest,
    pub(super) invocations: std::sync::Arc<AtomicU64>,
}

pub(super) fn post_dispatch_approval_commit_fixture(
    request_id: &str,
    failure: PostDispatchApprovalCommitFailure,
) -> PostDispatchApprovalCommitFixture {
    let server = "post-dispatch-approval-commit-server";
    let tool = "execute";
    let mut kernel = make_kernel(make_config());
    kernel.set_governed_approval_replay_store(Box::new(PostDispatchFailingApprovalReplayStore {
        failure,
    }));
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(CountingDispatchServer {
        id: server.to_string(),
        tool: tool.to_string(),
        invocations: std::sync::Arc::clone(&invocations),
    }));
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let intent = make_governed_intent(
        &format!("intent-{request_id}"),
        server,
        tool,
        "exercise post-dispatch replay commit failure handling",
        1,
        "USD",
    );
    let mut request = make_request(request_id, &capability, tool, server);
    let approver = install_dispatch_test_approver(&mut kernel)
        .expect("install independent dispatch test approver");
    approve_dispatch_request(
        &kernel,
        &approver,
        &agent.public_key(),
        &mut request,
        intent,
    )
    .expect("bind dispatch test approval");
    let snapshot = kernel.authority_snapshot();
    PostDispatchApprovalCommitFixture {
        approver,
        snapshot,
        kernel,
        agent,
        capability,
        request,
        invocations,
    }
}

impl ExecutionNonceStore for RecordingExecutionNonceStore {
    fn reserve_until(&self, id: &str, expiry: i64) -> Result<bool, KernelError> {
        self.reserve_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.reserve_until(id, expiry)
    }
    fn reserve_for_dispatch(
        &self,
        id: &str,
        expiry: i64,
        owner: &str,
    ) -> Result<bool, KernelError> {
        self.reserve_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.reserve_for_dispatch(id, expiry, owner)
    }
    fn rollback_dispatch_reservation(&self, id: &str, owner: &str) -> Result<bool, KernelError> {
        self.inner.rollback_dispatch_reservation(id, owner)
    }
    fn is_consumed(&self, id: &str) -> Result<bool, KernelError> {
        self.inner.is_consumed(id)
    }
}

struct PanickingDispatchCredentialFixture {
    kernel: ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    capability: CapabilityToken,
    request: ToolCallRequest,
    reserve_calls: std::sync::Arc<AtomicU64>,
    rollback_calls: std::sync::Arc<AtomicU64>,
}

impl ExecutionNonceStore for PanickingDispatchExecutionNonceStore {
    fn reserve_until(&self, _nonce_id: &str, _expiry: i64) -> Result<bool, KernelError> {
        Ok(true)
    }

    fn reserve_for_dispatch(
        &self,
        nonce_id: &str,
        nonce_expires_at: i64,
        reservation_id: &str,
    ) -> Result<bool, KernelError> {
        self.reserve_calls.fetch_add(1, Ordering::SeqCst);
        if self.panic_during_reserve {
            panic!("sensitive execution nonce reserve panic payload");
        }
        self.inner
            .reserve_for_dispatch(nonce_id, nonce_expires_at, reservation_id)
    }

    fn rollback_dispatch_reservation(
        &self,
        nonce_id: &str,
        reservation_id: &str,
    ) -> Result<bool, KernelError> {
        self.rollback_calls.fetch_add(1, Ordering::SeqCst);
        if self.panic_during_rollback {
            panic!("sensitive execution nonce rollback panic payload");
        }
        self.inner
            .rollback_dispatch_reservation(nonce_id, reservation_id)
    }
    fn is_consumed(&self, nonce_id: &str) -> Result<bool, KernelError> {
        self.inner.is_consumed(nonce_id)
    }
}

#[derive(Default)]
struct CapturingRuntimeTraceObserver {
    source_sequences: Mutex<Vec<u64>>,
}

impl RuntimeTraceObserver for CapturingRuntimeTraceObserver {
    fn observe(&self, event: RuntimeTraceEvent) {
        let source_sequence = match event {
            RuntimeTraceEvent::RevocationCommitted {
                source_sequence, ..
            }
            | RuntimeTraceEvent::RevocationAdmission {
                source_sequence, ..
            }
            | RuntimeTraceEvent::ReceiptAppended {
                source_sequence, ..
            } => source_sequence,
        };
        match self.source_sequences.lock() {
            Ok(mut source_sequences) => source_sequences.push(source_sequence),
            Err(poisoned) => poisoned.into_inner().push(source_sequence),
        }
    }
}

#[async_trait::async_trait]
impl ToolServerConnection for RevocationWindowServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        self.tools.clone()
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        while !self.released.load(Ordering::Acquire) {
            self.release_notify.notified().await;
        }
        Ok(serde_json::json!({"status": "completed"}))
    }
}

fn install_revocation_window_server(
    kernel: &mut ChioKernel,
    server: &str,
    tool: &str,
) -> (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<AtomicU64>,
) {
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(RevocationWindowServer {
        id: server.to_string(),
        tools: vec![tool.to_string()],
        started: std::sync::Arc::clone(&started),
        released: std::sync::Arc::clone(&released),
        release_notify: std::sync::Arc::clone(&release_notify),
        invocations: std::sync::Arc::clone(&invocations),
    }));
    (started, released, release_notify, invocations)
}

pub(super) fn request_with_replayed_approval(
    request_id: &str,
) -> Result<
    (
        ChioKernel,
        Keypair,
        CapabilityToken,
        ToolCallRequest,
        Arc<super::durable_admission::TestAdmissionOperationStore>,
    ),
    KernelError,
> {
    let server = "dispatch-credentials-server";
    let tool = "execute";
    let agent = make_keypair();
    let (mut kernel, capability, store) =
        super::support_monetary::make_dpop_kernel_and_cap_with_store(&agent, server, tool);
    let arguments = serde_json::json!({"operation": "settle"});
    let mut request =
        make_request_with_arguments(request_id, &capability, tool, server, arguments.clone());
    let intent = make_governed_intent(
        "dispatch-credentials-intent",
        server,
        tool,
        "settle approved operation",
        1,
        "USD",
    );
    let approver = install_dispatch_test_approver(&mut kernel)?;
    approve_dispatch_request(
        &kernel,
        &approver,
        &agent.public_key(),
        &mut request,
        intent,
    )?;
    request.dpop_proof = Some(make_dpop_proof(
        &agent,
        &capability,
        server,
        tool,
        &arguments,
        &format!("dpop-{request_id}"),
    ));
    kernel.consume_governed_approval_for_dispatch(&request)?;
    Ok((kernel, agent, capability, request, store))
}

fn assert_earlier_credentials_remain_fresh(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    capability: &CapabilityToken,
    store: &super::durable_admission::TestAdmissionOperationStore,
) -> Result<(), Box<dyn std::error::Error>> {
    kernel.verify_required_dpop_preview(request, capability)?;
    let history = store.dpop_history();
    assert!(!history.is_empty());
    assert!(history.iter().all(|claim| {
        claim.disposition ==
        crate::admission_operation::dpop_claim::DpopReplayClaimDisposition::ReleasedBeforeDispatch
    }));
    Ok(())
}

fn request_with_panicking_execution_nonce_store(
    request_id: &str,
    panic_during_reserve: bool,
    panic_during_rollback: bool,
) -> Result<PanickingDispatchCredentialFixture, KernelError> {
    let server = "dispatch-credential-panic-server";
    let tool = "execute";
    let agent = make_keypair();
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new(server, vec![tool])));
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let nonce_config = ExecutionNonceConfig {
        nonce_ttl_secs: 300,
        nonce_store_capacity: 1024,
        require_nonce: false,
    };
    let reserve_calls = std::sync::Arc::new(AtomicU64::new(0));
    let rollback_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.set_execution_nonce_store(
        nonce_config.clone(),
        Box::new(PanickingDispatchExecutionNonceStore {
            inner: InMemoryExecutionNonceStore::from_config(&nonce_config),
            panic_during_reserve,
            panic_during_rollback,
            reserve_calls: std::sync::Arc::clone(&reserve_calls),
            rollback_calls: std::sync::Arc::clone(&rollback_calls),
        }),
    );

    let arguments = serde_json::json!({"operation": "settle"});
    let snapshot = kernel.authority_snapshot();
    let mut request =
        make_request_with_arguments(request_id, &capability, tool, server, arguments.clone());
    let nonce = mint_execution_nonce(
        &snapshot,
        binding_for_request(&capability, &request),
        &nonce_config,
        i64::try_from(current_unix_timestamp())
            .map_err(|_| chio_security_types::clock::ClockError::Overflow)?,
    )?;
    assert_nonce_authority(&nonce, &snapshot);
    request.execution_nonce = Some(nonce);

    Ok(PanickingDispatchCredentialFixture {
        kernel,
        snapshot,
        capability,
        request,
        reserve_calls,
        rollback_calls,
    })
}

pub(super) fn request_with_recording_execution_nonce_store(
    request_id: &str,
) -> Result<
    (
        ChioKernel,
        CapabilityToken,
        ToolCallRequest,
        std::sync::Arc<AtomicU64>,
    ),
    KernelError,
> {
    // These callers start a new evaluation. Direct reservations below keep
    // the exact Dispatch selection that minted the presented nonce.
    let fixture = recording_dispatch_fixture(request_id)?;
    Ok((
        fixture.kernel,
        fixture.capability,
        fixture.request,
        fixture.reserve_calls,
    ))
}

struct RecordingDispatchFixture {
    kernel: ChioKernel,
    snapshot: Arc<KernelAuthoritySnapshot>,
    capability: CapabilityToken,
    request: ToolCallRequest,
    reserve_calls: Arc<AtomicU64>,
}

// This setup has no nonce yet. Approval tests bind their original intent
// before the one and only issuance under this captured Dispatch selection.
fn recording_dispatch_inputs(
    request_id: &str,
) -> (RecordingDispatchFixture, PublicKey, ExecutionNonceConfig) {
    let server = "owned-execution-nonce-server";
    let tool = "execute";
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new(server, vec![tool])));
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let nonce_config = ExecutionNonceConfig {
        nonce_ttl_secs: 300,
        nonce_store_capacity: 1024,
        require_nonce: false,
    };
    let reserve_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.set_execution_nonce_store(
        nonce_config.clone(),
        Box::new(RecordingExecutionNonceStore {
            inner: InMemoryExecutionNonceStore::default(),
            reserve_calls: std::sync::Arc::clone(&reserve_calls),
        }),
    );

    let snapshot = kernel.authority_snapshot();
    let request = make_request_with_arguments(
        request_id,
        &capability,
        tool,
        server,
        serde_json::json!({"operation": "owned"}),
    );
    (
        RecordingDispatchFixture {
            kernel,
            snapshot,
            capability,
            request,
            reserve_calls,
        },
        agent.public_key(),
        nonce_config,
    )
}

pub(super) struct UnissuedApprovalDispatch {
    pub(super) kernel: ChioKernel,
    pub(super) snapshot: Arc<KernelAuthoritySnapshot>,
    pub(super) subject: PublicKey,
    pub(super) request: ToolCallRequest,
    pub(super) reserve_calls: Arc<AtomicU64>,
}

pub(super) fn unissued_approval_dispatch(request_id: &str) -> UnissuedApprovalDispatch {
    let (fixture, subject, _) = recording_dispatch_inputs(request_id);
    UnissuedApprovalDispatch {
        kernel: fixture.kernel,
        snapshot: fixture.snapshot,
        subject,
        request: fixture.request,
        reserve_calls: fixture.reserve_calls,
    }
}

fn recording_dispatch_fixture(request_id: &str) -> Result<RecordingDispatchFixture, KernelError> {
    let (mut fixture, _, nonce_config) = recording_dispatch_inputs(request_id);
    let nonce = mint_execution_nonce(
        &fixture.snapshot,
        binding_for_request(&fixture.capability, &fixture.request),
        &nonce_config,
        i64::try_from(current_unix_timestamp())
            .map_err(|_| chio_security_types::clock::ClockError::Overflow)?,
    )?;
    assert_nonce_authority(&nonce, &fixture.snapshot);
    fixture.request.execution_nonce = Some(nonce);
    Ok(fixture)
}

#[test]
fn execution_nonce_is_owned_before_dispatch_and_retained_after_commit(
) -> Result<(), Box<dyn std::error::Error>> {
    let RecordingDispatchFixture {
        kernel,
        snapshot,
        capability: cap,
        request,
        reserve_calls: calls,
    } = recording_dispatch_fixture("owned-nonce")?;
    let reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &cap,
        false,
        current_unix_timestamp(),
        false,
    )?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    reservation.rollback_before_dispatch()?;
    let mut reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &cap,
        false,
        current_unix_timestamp(),
        false,
    )?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        reservation.commit()?,
        PaymentCredentialDisposition::RetainedAfterAuthorization
    );
    assert_eq!(
        reservation.rollback_before_dispatch_with_disposition()?,
        PaymentCredentialDisposition::RetainedAfterAuthorization
    );
    assert!(kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(request.execution_nonce.as_ref().ok_or("nonce")?.nonce_id())?);
    assert!(matches!(
        kernel.reserve_dispatch_credentials(
            &snapshot,
            &request,
            &cap,
            false,
            current_unix_timestamp(),
            false
        ),
        Err(KernelError::ExecutionNonce(ExecutionNonceError::Replayed))
    ));
    Ok(())
}

#[test]
fn execution_nonce_store_allows_dispatch_and_denies_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, _capability, request, reserve_calls) =
        request_with_recording_execution_nonce_store("owned-dispatch-first")?;

    let response = kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);

    let mut replay = request;
    replay.request_id = "owned-dispatch-replay".to_string();
    let response = kernel.evaluate_tool_call_blocking(&replay)?;
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.reason.is_some());
    assert!(reserve_calls.load(Ordering::SeqCst) >= 1);
    Ok(())
}

#[test]
fn dispatch_credential_reserve_panic_is_contained_and_rolled_back(
) -> Result<(), Box<dyn std::error::Error>> {
    let PanickingDispatchCredentialFixture {
        kernel,
        snapshot,
        capability,
        request,
        reserve_calls,
        rollback_calls,
    } = request_with_panicking_execution_nonce_store("credential-reserve-panic", true, false)?;

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        kernel.reserve_dispatch_credentials(
            &snapshot,
            &request,
            &capability,
            false,
            current_unix_timestamp(),
            false,
        )
    }));
    let Ok(Err(error)) = result else {
        panic!("reservation panic must become a fail-closed error");
    };
    let error = error.to_string();
    assert!(error.contains("execution nonce reservation panicked; denying fail-closed"));
    assert!(!error.contains("sensitive execution nonce reserve panic payload"));
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
    assert!(!kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(request.execution_nonce.as_ref().ok_or("nonce")?.nonce_id())?);
    Ok(())
}

#[test]
fn dispatch_credential_rollback_panic_is_contained_and_aggregated(
) -> Result<(), Box<dyn std::error::Error>> {
    let PanickingDispatchCredentialFixture {
        kernel,
        snapshot,
        capability,
        request,
        reserve_calls,
        rollback_calls,
    } = request_with_panicking_execution_nonce_store("credential-rollback-panic", false, true)?;
    let reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    )?;

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reservation.rollback_before_dispatch()
    }));
    let Ok(Err(error)) = result else {
        panic!("rollback panic must become a fail-closed error");
    };
    let error = error.to_string();
    assert!(error.contains("execution nonce reservation rollback panicked"));
    assert!(!error.contains("sensitive execution nonce rollback panic payload"));
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
    assert!(kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(request.execution_nonce.as_ref().ok_or("nonce")?.nonce_id())?);
    Ok(())
}

#[test]
fn dispatch_credential_drop_contains_rollback_panic_during_unwind(
) -> Result<(), Box<dyn std::error::Error>> {
    let PanickingDispatchCredentialFixture {
        kernel,
        snapshot,
        capability,
        request,
        reserve_calls,
        rollback_calls,
    } = request_with_panicking_execution_nonce_store("credential-drop-panic", false, true)?;
    let reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    )?;

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _reservation = reservation;
        panic!("outer evaluation panic");
    }));
    let Err(payload) = result else {
        panic!("the outer evaluation panic must remain observable");
    };
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("outer evaluation panic")
    );
    assert_eq!(reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rollback_calls.load(Ordering::SeqCst), 1);
    assert!(kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(request.execution_nonce.as_ref().ok_or("nonce")?.nonce_id())?);
    Ok(())
}

#[test]
fn committed_operation_owned_dpop_survives_reservation_drop(
) -> Result<(), Box<dyn std::error::Error>> {
    let agent = make_keypair();
    let (kernel, capability, store, enroll) =
        super::support_monetary::make_dpop_kernel_and_cap_with_enrollment(
            &agent,
            "durable-credential-server",
            "execute",
        );
    let mut request = make_request(
        "committed-dpop",
        &capability,
        "execute",
        "durable-credential-server",
    );
    request.dpop_proof = Some(make_dpop_proof(
        &agent,
        &capability,
        &request.server_id,
        &request.tool_name,
        &request.arguments,
        "committed-dpop-nonce",
    ));
    enroll(&kernel, &request)?;
    let snapshot = kernel.authority_snapshot();
    let admission = super::durable_admission::dpop_acquisition::claim(&kernel, &request);
    let mut reservation = kernel.reserve_admitted_dispatch_credentials(
        &snapshot,
        &request,
        true,
        current_unix_timestamp(),
        Some(&admission),
        0,
    )?;
    assert_eq!(
        reservation.commit()?,
        PaymentCredentialDisposition::RetainedAfterAuthorization
    );
    drop(reservation);
    let history = store.dpop_history();
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].disposition,
        crate::admission_operation::dpop_claim::DpopReplayClaimDisposition::ReservedBeforeDispatch
    );
    Ok(())
}

const DISPATCH_TEST_TENANT: &str = "dispatch-fixture-tenant";

fn install_dispatch_test_approver(kernel: &mut ChioKernel) -> Result<Keypair, KernelError> {
    let approver = make_keypair();
    kernel
        .set_governed_approval_policy(DISPATCH_TEST_TENANT.into(), vec![approver.public_key()])?;
    Ok(approver)
}

fn approve_dispatch_request(
    kernel: &ChioKernel,
    approver: &Keypair,
    subject: &PublicKey,
    request: &mut ToolCallRequest,
    mut intent: GovernedTransactionIntent,
) -> Result<(), KernelError> {
    assert_eq!(request.capability.subject, subject.id());
    crate::approval::ToolApprovalContext::bind(
        &mut intent,
        &request.capability,
        &request.arguments,
        &request.request_id,
        kernel.policy_hash(),
        DISPATCH_TEST_TENANT,
    )?;
    request.approval_token = Some(make_governed_approval_token(
        approver,
        subject,
        &intent,
        &request.request_id,
    ));
    request.governed_intent = Some(intent);
    Ok(())
}

#[test]
fn committed_approval_retains_signed_horizon_under_capacity_pressure(
) -> Result<(), Box<dyn std::error::Error>> {
    let server = "committed-approval-horizon-server";
    let tool = "execute";
    let agent = make_keypair();
    let (mut kernel, capability) = make_dpop_kernel_and_cap(&agent, server, tool);
    kernel.set_governed_approval_replay_store(Box::new(
        InMemoryGovernedApprovalReplayStore::new(1).expect("positive replay store test capacities"),
    ));

    let approver = install_dispatch_test_approver(&mut kernel)?;
    let intent = make_governed_intent(
        "committed-approval-horizon-intent",
        server,
        tool,
        "settle approved operation",
        1,
        "USD",
    );
    let snapshot = kernel.authority_snapshot();
    let mut committed_request = make_request_with_arguments(
        "committed-approval-horizon-first",
        &capability,
        tool,
        server,
        serde_json::json!({"operation": "settle"}),
    );
    approve_dispatch_request(
        &kernel,
        &approver,
        &agent.public_key(),
        &mut committed_request,
        intent.clone(),
    )?;

    let mut reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &committed_request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    )?;
    let _disposition = reservation.commit()?;
    drop(reservation);

    let replay_error = match kernel.reserve_dispatch_credentials(
        &snapshot,
        &committed_request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    ) {
        Ok(_) => return Err(std::io::Error::other("approval replay was accepted").into()),
        Err(error) => error,
    };
    assert!(replay_error
        .to_string()
        .contains("approval token has already been consumed"));

    let pressure_snapshot = kernel.authority_snapshot();
    let mut pressure_request = make_request_with_arguments(
        "committed-approval-horizon-second",
        &capability,
        tool,
        server,
        serde_json::json!({"operation": "settle"}),
    );
    approve_dispatch_request(
        &kernel,
        &approver,
        &agent.public_key(),
        &mut pressure_request,
        intent,
    )?;
    let capacity_error = match kernel.reserve_dispatch_credentials(
        &pressure_snapshot,
        &pressure_request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    ) {
        Ok(_) => {
            return Err(
                std::io::Error::other("approval capacity pressure evicted a live marker").into(),
            );
        }
        Err(error) => error,
    };
    assert!(capacity_error.to_string().contains("capacity exhausted"));
    Ok(())
}

#[test]
fn default_governed_approval_replay_store_accepts_once_and_denies_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    let server = "default-approval-replay-server";
    let tool = "compute";
    let mut kernel =
        ChioKernel::new_with_clock(make_monetary_config(), chio_test_support::clock::clock())?;
    kernel.register_tool_server(Box::new(MonetaryCostServer::new(server, 1, "USD")));
    let agent = make_keypair();
    let scope = make_scope(vec![make_governed_monetary_grant(
            server, tool, 10, 100, "USD", 1,
        )]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = kernel.issue_capability(&agent.public_key(), scope, 300)?;
    let request_id = "default-approval-replay-request";
    let approver = install_dispatch_test_approver(&mut kernel)?;
    let intent = make_governed_intent(
        "default-approval-replay-intent",
        server,
        tool,
        "prove the default replay store remains compatible",
        10,
        "USD",
    );
    let snapshot = kernel.authority_snapshot();
    let mut request = make_request_with_arguments(
        request_id,
        &capability,
        tool,
        server,
        serde_json::json!({"operation": "settle"}),
    );
    approve_dispatch_request(
        &kernel,
        &approver,
        &agent.public_key(),
        &mut request,
        intent,
    )?;

    let mut reservation = kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    )?;
    reservation.commit()?;
    let replay_error = match kernel.reserve_dispatch_credentials(
        &snapshot,
        &request,
        &capability,
        false,
        current_unix_timestamp(),
        false,
    ) {
        Ok(_) => return Err(std::io::Error::other("approval replay was accepted").into()),
        Err(error) => error,
    };
    assert!(replay_error.to_string().contains("replay detected"));
    Ok(())
}

#[test]
fn hosted_url_elicitation_commits_credentials_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = request_with_panicking_execution_nonce_store(
        "hosted-url-credential-rollback",
        false,
        false,
    )?;
    let stream_attempts = std::sync::Arc::new(AtomicU64::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(UrlElicitationBeforeSideEffectServer::new(
            &fixture.request.server_id,
            vec![&fixture.request.tool_name],
            std::sync::Arc::clone(&stream_attempts),
        )));

    let result = fixture.kernel.evaluate_tool_call_blocking(&fixture.request);

    assert!(matches!(
        result,
        Err(KernelError::UrlElicitationsRequired { .. })
    ));
    assert_eq!(stream_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.rollback_calls.load(Ordering::SeqCst),
        0,
        "a tool-controlled URL elicitation cannot prove that dispatch had no side effects"
    );
    assert!(fixture
        .kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(
            fixture
                .request
                .execution_nonce
                .as_ref()
                .ok_or("nonce")?
                .nonce_id()
        )?);
    assert_eq!(fixture.kernel.receipt_log().len(), 1);
    Ok(())
}

#[test]
fn nested_url_elicitation_commits_credentials_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = request_with_panicking_execution_nonce_store(
        "nested-url-credential-rollback",
        false,
        false,
    )?;
    let stream_attempts = std::sync::Arc::new(AtomicU64::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(UrlElicitationBeforeSideEffectServer::new(
            &fixture.request.server_id,
            vec![&fixture.request.tool_name],
            std::sync::Arc::clone(&stream_attempts),
        )));
    let session_id = fixture.kernel.open_session(
        fixture.request.agent_id.clone(),
        vec![fixture.capability.clone()],
    )?;
    fixture.kernel.activate_session(&session_id)?;
    let context = make_operation_context(
        &session_id,
        &fixture.request.request_id,
        &fixture.request.agent_id,
    );
    fixture
        .kernel
        .begin_session_request(&context, OperationKind::ToolCall, true)?;
    let mut client = NoopNestedFlowClient;

    let result = fixture.kernel.evaluate_tool_call_with_nested_flow_client(
        EvaluationAuthority::local(&fixture.kernel.authority_snapshot()),
        &context,
        &fixture.request,
        &mut client,
        None,
    );

    assert!(matches!(
        result,
        Err(KernelError::UrlElicitationsRequired { .. })
    ));
    assert_eq!(stream_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.reserve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.rollback_calls.load(Ordering::SeqCst),
        0,
        "a nested tool-controlled URL elicitation cannot prove that dispatch had no side effects"
    );
    assert!(fixture
        .kernel
        .execution_nonce_store
        .as_ref()
        .ok_or("nonce store")?
        .is_consumed(
            fixture
                .request
                .execution_nonce
                .as_ref()
                .ok_or("nonce")?
                .nonce_id()
        )?);
    assert_eq!(fixture.kernel.receipt_log().len(), 1);
    fixture
        .kernel
        .complete_session_request(&session_id, &context.request_id)?;
    Ok(())
}

#[test]
fn hosted_url_elicitation_does_not_attempt_credential_rollback_after_dispatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = request_with_panicking_execution_nonce_store(
        "hosted-url-credential-cleanup-failure",
        false,
        true,
    )?;
    let stream_attempts = std::sync::Arc::new(AtomicU64::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(UrlElicitationBeforeSideEffectServer::new(
            &fixture.request.server_id,
            vec![&fixture.request.tool_name],
            std::sync::Arc::clone(&stream_attempts),
        )));

    let result = fixture.kernel.evaluate_tool_call_blocking(&fixture.request);

    assert!(matches!(
        result,
        Err(KernelError::UrlElicitationsRequired { .. })
    ));
    assert_eq!(stream_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.rollback_calls.load(Ordering::SeqCst), 0);
    let receipt_log = fixture.kernel.receipt_log();
    assert_eq!(receipt_log.len(), 1);
    assert_receipt_authority(&receipt_log.receipts()[0], &fixture.snapshot)?;
    Ok(())
}

#[test]
fn nested_url_elicitation_does_not_attempt_credential_rollback_after_dispatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = request_with_panicking_execution_nonce_store(
        "nested-url-credential-cleanup-failure",
        false,
        true,
    )?;
    let stream_attempts = std::sync::Arc::new(AtomicU64::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(UrlElicitationBeforeSideEffectServer::new(
            &fixture.request.server_id,
            vec![&fixture.request.tool_name],
            std::sync::Arc::clone(&stream_attempts),
        )));
    let session_id = fixture.kernel.open_session(
        fixture.request.agent_id.clone(),
        vec![fixture.capability.clone()],
    )?;
    fixture.kernel.activate_session(&session_id)?;
    let context = make_operation_context(
        &session_id,
        &fixture.request.request_id,
        &fixture.request.agent_id,
    );
    fixture
        .kernel
        .begin_session_request(&context, OperationKind::ToolCall, true)?;
    let mut client = NoopNestedFlowClient;

    let result = fixture.kernel.evaluate_tool_call_with_nested_flow_client(
        EvaluationAuthority::local(&fixture.kernel.authority_snapshot()),
        &context,
        &fixture.request,
        &mut client,
        None,
    );

    assert!(matches!(
        result,
        Err(KernelError::UrlElicitationsRequired { .. })
    ));
    assert_eq!(stream_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.rollback_calls.load(Ordering::SeqCst), 0);
    let receipt_log = fixture.kernel.receipt_log();
    assert_eq!(receipt_log.len(), 1);
    assert_receipt_authority(&receipt_log.receipts()[0], &fixture.snapshot)?;
    fixture
        .kernel
        .complete_session_request(&session_id, &context.request_id)?;
    Ok(())
}

#[test]
fn terminal_allow_persistence_rechecks_revocation_at_append_boundary(
) -> Result<(), Box<dyn std::error::Error>> {
    let server = "revocation-append-boundary";
    let tool = "write";
    let kernel = make_kernel(make_config());
    let receipt_snapshot = kernel.authority_snapshot();
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request("revocation-append-boundary", &capability, tool, server);
    let output = ToolCallOutput::Value(serde_json::json!({"status": "completed"}));
    let receipt_content = receipt_content_for_output(Some(&output), None)?;
    let action = ToolCallAction::from_parameters(request.arguments.clone())?;
    // This storage test has no authenticated admission.
    let params = ReceiptParams {
        subject: None,
        request_id: Some(&request.request_id),
        capability_id: &capability.id,
        tool_name: &request.tool_name,
        server_id: &request.server_id,
        decision: Decision::Allow,
        action,
        content_hash: receipt_content.content_hash,
        canonical_content: receipt_content.canonical_content,
        metadata: receipt_content.metadata,
        timestamp: current_unix_timestamp(),
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
    };
    let receipt = kernel.build_and_sign_receipt(&receipt_snapshot, None, params)?;
    assert!(receipt.subject.is_none());
    assert_receipt_authority(&receipt, &receipt_snapshot)?;

    kernel.revoke_capability(&capability.id)?;
    let result = kernel.record_chio_receipt_with_federation(&receipt_snapshot, &request, &receipt);

    assert!(matches!(
        result,
        Err(KernelError::CapabilityRevoked(ref capability_id))
            if capability_id == &capability.id
    ));
    assert!(kernel.receipt_log().is_empty());
    Ok(())
}

#[test]
fn allow_receipt_append_linearizes_with_concurrent_revocation(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let receipt_snapshot = kernel.authority_snapshot();
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("revocation-linearization-server", "write")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request(
        "revocation-linearization",
        &capability,
        "write",
        "revocation-linearization-server",
    );
    let output = ToolCallOutput::Value(serde_json::json!({"status": "completed"}));
    let receipt_content = receipt_content_for_output(Some(&output), None)?;
    // This storage test has no authenticated admission.
    let params = ReceiptParams {
        subject: None,
        request_id: Some(&request.request_id),
        capability_id: &capability.id,
        tool_name: &request.tool_name,
        server_id: &request.server_id,
        decision: Decision::Allow,
        action: ToolCallAction::from_parameters(request.arguments.clone())?,
        content_hash: receipt_content.content_hash,
        canonical_content: receipt_content.canonical_content,
        metadata: receipt_content.metadata,
        timestamp: current_unix_timestamp(),
        trust_level: chio_core::receipt::kinds::TrustLevel::default(),
        tenant_id: None,
    };
    let receipt = kernel.build_and_sign_receipt(&receipt_snapshot, None, params)?;
    assert!(receipt.subject.is_none());
    assert_receipt_authority(&receipt, &receipt_snapshot)?;

    let (read_observed_sender, read_observed_receiver) = mpsc::sync_channel(1);
    let (release_read_sender, release_read_receiver) = mpsc::sync_channel(1);
    let revocation_store = std::sync::Arc::new(PausingRevocationReadStore {
        revoked: AtomicBool::new(false),
        pause_next_read: AtomicBool::new(true),
        read_observed: read_observed_sender,
        release_read: Mutex::new(release_read_receiver),
    });
    kernel.set_revocation_store_handle(revocation_store);
    let kernel = std::sync::Arc::new(kernel);

    let record_kernel = std::sync::Arc::clone(&kernel);
    let record_request = request.clone();
    let record_receipt = receipt.clone();
    let record = thread::spawn(move || {
        record_kernel.record_chio_receipt_with_federation(
            &receipt_snapshot,
            &record_request,
            &record_receipt,
        )
    });
    read_observed_receiver.recv_timeout(Duration::from_secs(1))?;

    let revoke_kernel = std::sync::Arc::clone(&kernel);
    let capability_id = capability.id.clone();
    let (revoke_done_sender, revoke_done_receiver) = mpsc::sync_channel(1);
    let revoke = thread::spawn(move || {
        let result = revoke_kernel.revoke_capability(&capability_id);
        let _ = revoke_done_sender.send(());
        result
    });
    let revocation_committed_before_release = revoke_done_receiver
        .recv_timeout(Duration::from_millis(250))
        .is_ok();
    release_read_sender.send(())?;

    let record_result = record
        .join()
        .map_err(|_| "allow receipt record thread panicked")?;
    revoke
        .join()
        .map_err(|_| "concurrent revocation thread panicked")??;
    if revocation_committed_before_release {
        assert!(matches!(
            record_result,
            Err(KernelError::CapabilityRevoked(ref capability_id))
                if capability_id == &capability.id
        ));
        assert!(kernel.receipt_log().is_empty());
    } else {
        record_result?;
        assert_eq!(kernel.receipt_log().len(), 1);
    }
    Ok(())
}

#[test]
fn installing_runtime_trace_observer_starts_sequence_at_one(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut kernel = make_kernel(make_config());
    let receipt_snapshot = kernel.authority_snapshot();
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("late-observer-server", "read")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request(
        "late-observer-request",
        &capability,
        "read",
        "late-observer-server",
    );

    kernel.check_tool_call_revocation_admission(&request)?;
    let receipt = make_signed_receipt(&receipt_snapshot, "late-observer-receipt");
    kernel.record_chio_receipt(&receipt_snapshot, &receipt)?;
    kernel.revoke_capability(&capability.id)?;

    assert_eq!(kernel.runtime_trace_sequence.load(Ordering::SeqCst), 0);

    let observer = std::sync::Arc::new(CapturingRuntimeTraceObserver::default());
    kernel.set_runtime_trace_observer(observer.clone());
    let scope = make_scope(vec![make_grant("late-observer-server", "write")]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let observed_capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    kernel.revoke_capability(&observed_capability.id)?;

    let source_sequences = match observer.source_sequences.lock() {
        Ok(source_sequences) => source_sequences.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    assert_eq!(source_sequences, vec![1]);
    Ok(())
}

#[test]
fn hosted_late_approval_replay_rolls_back_earlier_credentials(
) -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, _agent, capability, request, store) =
        request_with_replayed_approval("hosted-credential-rollback")?;

    let response = kernel.evaluate_tool_call_blocking(&request)?;

    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("approval token has already been consumed")));
    assert_earlier_credentials_remain_fresh(&kernel, &request, &capability, &store)
}

#[test]
fn nested_late_approval_replay_rolls_back_credentials_and_dispatch_claim(
) -> Result<(), Box<dyn std::error::Error>> {
    let (kernel, agent, capability, request, store) =
        request_with_replayed_approval("nested-credential-rollback")?;
    let session_id =
        kernel.open_session(agent.public_key().id().to_hex(), vec![capability.clone()])?;
    kernel.activate_session(&session_id)?;
    let context = make_operation_context(&session_id, &request.request_id, &request.agent_id);
    kernel.begin_session_request(&context, OperationKind::ToolCall, true)?;
    let mut client = NoopNestedFlowClient;

    let response = kernel.evaluate_tool_call_with_nested_flow_client(
        EvaluationAuthority::local(&kernel.authority_snapshot()),
        &context,
        &request,
        &mut client,
        None,
    )?;

    assert_eq!(response.verdict, Verdict::Deny);
    kernel.request_session_cancellation(&session_id, &context.request_id)?;
    assert_earlier_credentials_remain_fresh(&kernel, &request, &capability, &store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_post_dispatch_approval_commit_failure_records_terminal_receipt(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = post_dispatch_approval_commit_fixture(
        "hosted-post-dispatch-commit-failure",
        PostDispatchApprovalCommitFailure::OwnershipLost,
    );

    let error = fixture
        .kernel
        .evaluate_tool_call(&fixture.request)
        .await
        .expect_err("post-dispatch approval commit failure must fail closed");

    assert!(error
        .to_string()
        .contains("marker retention outcome unknown"));
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    let receipt_log = fixture.kernel.receipt_log();
    assert_eq!(receipt_log.len(), 1);
    let receipt = receipt_log
        .get(0)
        .ok_or_else(|| std::io::Error::other("terminal commit-failure receipt missing"))?;
    assert!(receipt.is_cancelled());
    assert_eq!(
        receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/chio_runtime/identity_disposition"))
            .and_then(serde_json::Value::as_str),
        Some("terminal")
    );
    assert!(receipt.decision.as_ref().is_some_and(|decision| matches!(
        decision,
        Decision::Cancelled { reason }
            if reason == "dispatch credential commit failed after tool execution"
    )));
    assert_receipt_authority(receipt, &fixture.snapshot)?;
    assert_ne!(receipt.signer, fixture.approver.public_key().id());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_post_dispatch_approval_commit_failure_records_terminal_receipt(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = post_dispatch_approval_commit_fixture(
        "nested-post-dispatch-commit-failure",
        PostDispatchApprovalCommitFailure::StoreError,
    );
    let session_id = fixture.kernel.open_session(
        fixture.agent.public_key().id().to_hex(),
        vec![fixture.capability.clone()],
    )?;
    fixture.kernel.activate_session(&session_id)?;
    let context = make_operation_context(
        &session_id,
        &fixture.request.request_id,
        &fixture.request.agent_id,
    );
    fixture
        .kernel
        .begin_session_request(&context, OperationKind::ToolCall, true)?;
    let mut client = NoopNestedFlowClient;

    let error = fixture
        .kernel
        .evaluate_tool_call_with_nested_flow_client_async(
            EvaluationAuthority::local(&fixture.kernel.authority_snapshot()),
            &context,
            &fixture.request,
            &mut client,
            None,
        )
        .await
        .expect_err("nested post-dispatch approval commit failure must fail closed");

    assert!(error
        .to_string()
        .contains("injected post-dispatch approval commit failure"));
    assert_eq!(fixture.invocations.load(Ordering::SeqCst), 1);
    let receipt_log = fixture.kernel.receipt_log();
    assert_eq!(receipt_log.len(), 1);
    let receipt = receipt_log
        .get(0)
        .ok_or_else(|| std::io::Error::other("nested terminal commit-failure receipt missing"))?;
    assert!(receipt.is_cancelled());
    assert!(receipt.decision.as_ref().is_some_and(|decision| matches!(
        decision,
        Decision::Cancelled { reason }
            if reason == "dispatch credential commit failed after tool execution"
    )));
    assert_receipt_authority(receipt, &fixture.snapshot)?;
    assert_ne!(receipt.signer, fixture.approver.public_key().id());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_revocation_during_dispatch_prevents_allow_finalization(
) -> Result<(), Box<dyn std::error::Error>> {
    let server = "revocation-window-hosted";
    let tool = "write";
    let mut kernel = make_kernel(make_config());
    let (started, released, release_notify, invocations) =
        install_revocation_window_server(&mut kernel, server, tool);
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request("hosted-revocation-window", &capability, tool, server);
    let kernel = std::sync::Arc::new(kernel);
    let evaluation_kernel = std::sync::Arc::clone(&kernel);
    let evaluation =
        tokio::spawn(async move { evaluation_kernel.evaluate_tool_call(&request).await });

    tokio::time::timeout(Duration::from_secs(5), started.notified()).await?;
    kernel.revoke_capability(&capability.id)?;
    released.store(true, Ordering::Release);
    release_notify.notify_waiters();
    let response = tokio::time::timeout(Duration::from_secs(5), evaluation).await???;

    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(!response.receipt.is_allowed());
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("before allow finalization")));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_revocation_during_dispatch_prevents_allow_finalization(
) -> Result<(), Box<dyn std::error::Error>> {
    let server = "revocation-window-nested";
    let tool = "write";
    let mut kernel = make_kernel(make_config());
    let (started, released, release_notify, invocations) =
        install_revocation_window_server(&mut kernel, server, tool);
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant(server, tool)]);
    set_capability_trust_root_for_scope(&kernel, &scope);
    let capability = make_capability(
        &kernel,
        &agent,
        scope,
        300,
    );
    let request = make_request("nested-revocation-window", &capability, tool, server);
    let session_id =
        kernel.open_session(agent.public_key().id().to_hex(), vec![capability.clone()])?;
    kernel.activate_session(&session_id)?;
    let context = make_operation_context(&session_id, &request.request_id, &request.agent_id);
    kernel.begin_session_request(&context, OperationKind::ToolCall, true)?;
    let kernel = std::sync::Arc::new(kernel);
    let evaluation_kernel = std::sync::Arc::clone(&kernel);
    let evaluation = tokio::spawn(async move {
        let mut client = NoopNestedFlowClient;
        evaluation_kernel
            .evaluate_tool_call_with_nested_flow_client_async(
                EvaluationAuthority::local(&evaluation_kernel.authority_snapshot()),
                &context,
                &request,
                &mut client,
                None,
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), started.notified()).await?;
    kernel.revoke_capability(&capability.id)?;
    released.store(true, Ordering::Release);
    release_notify.notify_waiters();
    let response = tokio::time::timeout(Duration::from_secs(5), evaluation).await???;

    assert_eq!(invocations.load(Ordering::SeqCst), 1);
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(!response.receipt.is_allowed());
    assert!(response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("before allow finalization")));
    Ok(())
}
