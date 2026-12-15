//! Receipt authority must belong to an evaluation, not its executor thread.

use super::*;
use std::sync::Arc;
use tokio::sync::Notify;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Default)]
struct Gates {
    anonymous_started: Notify,
    tenant_started: Notify,
    release_anonymous: Notify,
    release_tenant: Notify,
}

struct GatedServer(Arc<Gates>);

#[async_trait::async_trait]
impl ToolServerConnection for GatedServer {
    fn server_id(&self) -> &str {
        "scope-server"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["echo".into()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        if arguments["anonymous"] == true {
            self.0.anonymous_started.notify_one();
            self.0.release_anonymous.notified().await;
        } else {
            self.0.anonymous_started.notified().await;
            self.0.tenant_started.notify_one();
            self.0.release_anonymous.notify_one();
            self.0.release_tenant.notified().await;
        }
        Ok(arguments)
    }
}

fn operation(request: &ToolCallRequest) -> ToolCallOperation {
    ToolCallOperation {
        dpop_proof: None,
        capability: request.capability.clone(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        arguments: request.arguments.clone(),
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        execution_nonce: None,
        model_metadata: None,
        extra_metadata: None,
    }
}

fn client() -> MockNestedFlowClient {
    MockNestedFlowClient {
        roots: Vec::new(),
        sampled_message: CreateMessageResult {
            role: "assistant".into(),
            content: serde_json::json!({"text": "unused"}),
            model: "unused".into(),
            stop_reason: None,
        },
        elicited_content: make_elicited_content(),
        cancel_parent_on_create_message: false,
        cancel_child_on_create_message: false,
        completed_elicitation_ids: Vec::new(),
        resource_updates: Vec::new(),
        resources_list_changed_count: 0,
    }
}

// A session tool call needs an authenticated tenant, so the anonymous side
// is an unscoped evaluation racing a tenant session's nested evaluation.
#[tokio::test(flavor = "current_thread")]
async fn anonymous_async_receipt_cannot_inherit_a_concurrent_tenant() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let gates = Arc::new(Gates::default());
    kernel.register_tool_server(Box::new(GatedServer(Arc::clone(&gates))));
    let subject = make_keypair();
    let cap = make_pinned_capability(
        &kernel,
        &subject,
        make_scope(vec![make_grant("scope-server", "echo")]),
        300,
    );
    let session = kernel.open_session(subject.public_key().id().to_hex(), vec![cap.clone()])?;
    kernel.set_session_auth_context(&session, oauth_auth_with_enterprise_tenant("tenant-B"))?;
    kernel.activate_session(&session)?;
    // Equal correlation IDs are legal across unrelated evaluation namespaces.
    let anonymous = make_request_with_arguments(
        "shared-correlation-id",
        &cap,
        "echo",
        "scope-server",
        serde_json::json!({"anonymous": true}),
    );
    let tenant = make_request_with_arguments(
        "shared-correlation-id",
        &cap,
        "echo",
        "scope-server",
        serde_json::json!({"anonymous": false}),
    );
    let context = OperationContext::new(
        session,
        RequestId::new(tenant.request_id.clone()),
        tenant.agent_id.clone(),
    );
    let tenant_operation = operation(&tenant);
    let mut tenant_client = client();
    let (anonymous, tenant) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                let result = Box::pin(kernel.evaluate_tool_call(&anonymous)).await;
                gates.release_tenant.notify_one();
                result
            },
            Box::pin(
                kernel.evaluate_tool_call_operation_with_nested_flow_client_async(
                    &context,
                    &tenant_operation,
                    &mut tenant_client,
                )
            )
        )
    })
    .await?;
    let anonymous = anonymous?;
    let tenant = tenant?;
    assert_eq!(anonymous.verdict, Verdict::Allow);
    assert_eq!(tenant.verdict, Verdict::Allow);
    assert_eq!(anonymous.receipt.tenant_id, None);
    assert_eq!(tenant.receipt.tenant_id.as_deref(), Some("tenant-B"));
    assert!(anonymous
        .receipt
        .verify_signature(&kernel_receipt_key(&kernel))?);
    assert!(tenant
        .receipt
        .verify_signature(&kernel_receipt_key(&kernel))?);
    assert!(kernel.receipt_tenant_ids.is_empty());
    Ok(())
}

fn federation(remote: &str) -> ReceiptFederationAdmission {
    ReceiptFederationAdmission {
        remote_kernel_id: Some(remote.into()),
        peer: None,
        verified_treaty_material: None,
    }
}

fn assert_scope(tenant: Option<&str>, remote: Option<&str>) {
    assert_eq!(current_scoped_receipt_tenant_id().as_deref(), tenant);
    assert_eq!(
        current_scoped_receipt_federation_admission()
            .as_ref()
            .and_then(|admission| admission.remote_kernel_id.as_deref()),
        remote,
    );
}

#[tokio::test(flavor = "current_thread")]
async fn nested_receipt_evaluations_clear_and_restore_both_authority_scopes() {
    let _tenant = scope_receipt_tenant_id(Some("ambient".into()));
    let _federation = scope_receipt_federation_admission(Some(federation("ambient-peer")));
    scope_async_receipt_context(async {
        assert_scope(None, None);
        let _tenant = scope_receipt_tenant_id(Some("parent".into()));
        let _federation = scope_receipt_federation_admission(Some(federation("parent-peer")));
        scope_async_receipt_context(async {
            assert_scope(None, None);
            let _tenant = scope_receipt_tenant_id(Some("child".into()));
            let _federation = scope_receipt_federation_admission(Some(federation("child-peer")));
            tokio::task::yield_now().await;
            assert_scope(Some("child"), Some("child-peer"));
        })
        .await;
        assert_scope(Some("parent"), Some("parent-peer"));
        {
            let _tenant = scope_receipt_tenant_id(None);
            let _federation = scope_receipt_federation_admission(None);
            tokio::task::yield_now().await;
            assert_scope(None, None);
        }
        assert_scope(Some("parent"), Some("parent-peer"));
    })
    .await;
    assert_scope(Some("ambient"), Some("ambient-peer"));
}

#[test]
fn suspended_receipt_context_migrates_and_cleans_up_on_its_own_context() -> TestResult {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    for complete in [false, true] {
        let _tenant = scope_receipt_tenant_id(Some("first-thread".into()));
        let _federation = scope_receipt_federation_admission(Some(federation("first-peer")));
        let release = Arc::new(AtomicBool::new(false));
        let evaluation_release = Arc::clone(&release);
        let mut evaluation = Box::pin(scope_async_receipt_context(async move {
            let _tenant = scope_receipt_tenant_id(Some("evaluation".into()));
            let _federation =
                scope_receipt_federation_admission(Some(federation("evaluation-peer")));
            std::future::poll_fn(|_| {
                assert_scope(Some("evaluation"), Some("evaluation-peer"));
                if evaluation_release.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }));
        assert!(evaluation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        assert_scope(Some("first-thread"), Some("first-peer"));
        std::thread::scope(|threads| {
            threads
                .spawn(move || {
                    let _tenant = scope_receipt_tenant_id(Some("second-thread".into()));
                    let _federation =
                        scope_receipt_federation_admission(Some(federation("second-peer")));
                    release.store(complete, Ordering::SeqCst);
                    assert_eq!(
                        evaluation
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_ready(),
                        complete,
                    );
                    assert_scope(Some("second-thread"), Some("second-peer"));
                    drop(evaluation);
                    assert_scope(Some("second-thread"), Some("second-peer"));
                })
                .join()
                .map_err(|_| "receipt context migration thread panicked")
        })?;
        assert_scope(Some("first-thread"), Some("first-peer"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_a_suspended_evaluation_does_not_clear_the_current_one() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let mut abandoned = Box::pin(scope_async_receipt_context(async {
        let _tenant = scope_receipt_tenant_id(Some("abandoned".into()));
        let _federation = scope_receipt_federation_admission(Some(federation("abandoned-peer")));
        std::future::pending::<()>().await;
    }));
    assert!(abandoned
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    scope_async_receipt_context(async {
        let _tenant = scope_receipt_tenant_id(Some("current".into()));
        let _federation = scope_receipt_federation_admission(Some(federation("current-peer")));
        drop(abandoned);
        tokio::task::yield_now().await;
        assert_scope(Some("current"), Some("current-peer"));
    })
    .await;
    assert_scope(None, None);
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_session_evaluation_releases_only_its_receipt_context() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let gates = Arc::new(Gates::default());
    kernel.register_tool_server(Box::new(GatedServer(Arc::clone(&gates))));
    let subject = make_keypair();
    let cap = make_pinned_capability(
        &kernel,
        &subject,
        make_scope(vec![make_grant("scope-server", "echo")]),
        300,
    );
    let session = kernel.open_session(subject.public_key().id().to_hex(), vec![cap.clone()])?;
    kernel.set_session_auth_context(&session, oauth_auth_with_enterprise_tenant("cancelled"))?;
    kernel.activate_session(&session)?;
    let request = make_request_with_arguments(
        "cancelled-evaluation",
        &cap,
        "echo",
        "scope-server",
        serde_json::json!({"anonymous": false}),
    );
    let context = OperationContext::new(
        session,
        RequestId::new(&request.request_id),
        request.agent_id.clone(),
    );
    let operation = operation(&request);
    let mut client = client();
    let _tenant = scope_receipt_tenant_id(Some("host-thread".into()));
    let _federation = scope_receipt_federation_admission(Some(federation("host-peer")));
    let mut evaluation = Box::pin(
        kernel.evaluate_tool_call_operation_with_nested_flow_client_async(
            &context,
            &operation,
            &mut client,
        ),
    );
    gates.anonymous_started.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::select! {
            _ = gates.tenant_started.notified() => Ok(()),
            _ = &mut evaluation => Err("evaluation did not remain suspended at the tool"),
        }
    })
    .await??;
    assert_scope(Some("host-thread"), Some("host-peer"));
    drop(evaluation);
    assert_scope(Some("host-thread"), Some("host-peer"));
    assert!(kernel.receipt_tenant_ids.is_empty());
    assert!(kernel.receipt_federation_admissions.is_empty());
    // This verifies receipt-scope cleanup, not complete session-operation
    // cancellation or durable tool-outcome recovery.
    Ok(())
}

struct SessionRevocationGate {
    capability_id: String,
    pause_next_read: AtomicBool,
    started: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

struct GatedSessionRevocationStore {
    inner: InMemoryRevocationStore,
    gates: Vec<SessionRevocationGate>,
}

impl RevocationStore for GatedSessionRevocationStore {
    fn is_revoked(&self, capability_id: &str) -> Result<bool, RevocationStoreError> {
        for gate in &self.gates {
            if gate.capability_id == capability_id
                && gate.pause_next_read.swap(false, Ordering::SeqCst)
            {
                gate.started
                    .send(())
                    .map_err(|error| RevocationStoreError::Sync(error.to_string()))?;
                gate.release
                    .lock()
                    .map_err(|error| RevocationStoreError::Sync(error.to_string()))?
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|error| RevocationStoreError::Sync(error.to_string()))?;
            }
        }
        self.inner.is_revoked(capability_id)
    }

    fn revoke(&self, capability_id: &str) -> Result<bool, RevocationStoreError> {
        self.inner.revoke(capability_id)
    }
}

// Each authenticated session refuses under its own tenant namespace, so both
// concurrent sessions name one.
#[test]
fn concurrent_resource_denials_keep_authenticated_tenant_namespaces() -> TestResult {
    let mut kernel = make_kernel(make_config());
    let subject = make_keypair();
    let mut contexts = Vec::new();
    let mut operations = Vec::new();
    let mut gates = Vec::new();
    let mut controls = Vec::new();
    for tenant in ["tenant-a", "tenant-b"] {
        let capability = make_pinned_capability(
            &kernel,
            &subject,
            ChioScope {
                resource_grants: vec![ResourceGrant {
                    uri_pattern: "file:///workspace/*".into(),
                    operations: vec![Operation::Read],
                }],
                ..ChioScope::default()
            },
            300,
        );
        let session =
            kernel.open_session(subject.public_key().id().to_hex(), vec![capability.clone()])?;
        kernel.set_session_auth_context(&session, oauth_auth_with_enterprise_tenant(tenant))?;
        kernel.activate_session(&session)?;
        contexts.push(make_operation_context(
            &session,
            "shared-resource-request",
            &subject.public_key().id().to_hex(),
        ));
        let (started, observed) = mpsc::channel();
        let (release, resumed) = mpsc::channel();
        gates.push(SessionRevocationGate {
            capability_id: capability.id.clone(),
            pause_next_read: AtomicBool::new(true),
            started,
            release: Mutex::new(resumed),
        });
        controls.push((observed, release));
        operations.push(SessionOperation::ReadResource(ReadResourceOperation {
            capability,
            uri: "file:///workspace/private/data.txt".into(),
        }));
    }
    kernel.set_revocation_store(Box::new(GatedSessionRevocationStore {
        inner: InMemoryRevocationStore::new(),
        gates,
    }));

    let responses = std::thread::scope(|threads| -> TestResult<_> {
        let first =
            threads.spawn(|| kernel.evaluate_session_operation(&contexts[0], &operations[0]));
        controls[0].0.recv_timeout(Duration::from_secs(5))?;
        let second =
            threads.spawn(|| kernel.evaluate_session_operation(&contexts[1], &operations[1]));
        controls[1].0.recv_timeout(Duration::from_secs(5))?;
        controls[0].1.send(())?;
        let first = first
            .join()
            .map_err(|_| "first session evaluation panicked")?;
        controls[1].1.send(())?;
        let second = second
            .join()
            .map_err(|_| "second session evaluation panicked")?;
        Ok([first?, second?])
    })?;

    for (response, tenant) in responses.into_iter().zip(["tenant-a", "tenant-b"]) {
        let SessionOperationResponse::ResourceReadDenied { receipt } = response else {
            return Err("resource read did not produce a signed denial".into());
        };
        assert_eq!(
            receipt.decision,
            Some(Decision::Deny {
                reason: "no enforceable filesystem roots are available for this session".into(),
                guard: "session_roots".into(),
            })
        );
        assert_eq!(receipt.tenant_id.as_deref(), Some(tenant));
        let authority = AdmissionIdentifier::try_new(
            "coordinator_authority_id",
            format!("kernel:{}", kernel_receipt_key(&kernel).id().to_hex()),
        )?;
        let namespace =
            crate::admission_operation::AuthenticatedRequestNamespace::from_authentication_context(
                authority, tenant,
            )?;
        let metadata = receipt
            .metadata
            .as_ref()
            .ok_or("missing receipt metadata")?;
        assert_eq!(
            metadata["receipt_context"]["request_id"],
            "shared-resource-request"
        );
        assert_eq!(
            metadata["receipt_context"]["request_namespace_digest"],
            namespace.digest().as_str()
        );
        assert!(receipt.verify_signature(&kernel_receipt_key(&kernel))?);
    }
    assert!(kernel.receipt_tenant_ids.is_empty());
    Ok(())
}

/// An anonymous session (the local stdio edge) signs its resource refusal as
/// LocalSystem with no tenant; an authenticated session keeps its tenant.
#[test]
fn resource_denial_is_local_system_without_an_authenticated_tenant() -> TestResult {
    for tenant in [None, Some("tenant-a")] {
        let kernel = make_kernel(make_config());
        let subject = make_keypair();
        let capability = make_pinned_capability(
            &kernel,
            &subject,
            ChioScope {
                resource_grants: vec![ResourceGrant {
                    uri_pattern: "file:///workspace/*".into(),
                    operations: vec![Operation::Read],
                }],
                ..ChioScope::default()
            },
            300,
        );
        let session =
            kernel.open_session(subject.public_key().id().to_hex(), vec![capability.clone()])?;
        if let Some(tenant) = tenant {
            kernel.set_session_auth_context(&session, oauth_auth_with_enterprise_tenant(tenant))?;
        }
        kernel.activate_session(&session)?;
        let context = make_operation_context(
            &session,
            "local-resource-request",
            &subject.public_key().id().to_hex(),
        );
        let response = kernel.evaluate_session_operation(
            &context,
            &SessionOperation::ReadResource(ReadResourceOperation {
                capability,
                uri: "file:///workspace/private/data.txt".into(),
            }),
        )?;
        let SessionOperationResponse::ResourceReadDenied { receipt } = response else {
            return Err(
                format!("{tenant:?}: resource read did not produce a signed denial").into(),
            );
        };
        assert_eq!(receipt.tenant_id.as_deref(), tenant);
        assert!(receipt.verify_signature(&kernel_receipt_key(&kernel))?);
    }
    Ok(())
}
