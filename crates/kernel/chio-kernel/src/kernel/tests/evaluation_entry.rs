use super::*;
use crate::admission_operation::{AdmissionOperationError, LOCAL_SYSTEM_TENANT_ID};
use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
use crate::kernel::evaluation::EvaluationAuthority;
use chio_core_types::crypto::AuthorityRole;
use std::sync::OnceLock;

// The plain evaluation API keeps the properties the removed per-call token
// carried: the entry point fixes the purpose, takes one authority snapshot,
// and only an authenticated session supplies a tenant.

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn entry_kernel() -> (ChioKernel, Keypair, CapabilityToken) {
    let mut kernel = make_kernel(make_config());
    kernel.register_tool_server(Box::new(EchoServer::new("srv-a", vec!["read_file"])));
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("srv-a", "read_file")]);
    let capability = make_pinned_capability(&kernel, &agent, scope, 300);
    (kernel, agent, capability)
}

fn tracked_session(
    kernel: &ChioKernel,
    request: &ToolCallRequest,
    auth: Option<SessionAuthContext>,
) -> Result<SessionId, KernelError> {
    let session =
        kernel.open_session(request.agent_id.clone(), vec![request.capability.clone()])?;
    if let Some(auth) = auth {
        kernel.set_session_auth_context(&session, auth)?;
    }
    kernel.activate_session(&session)?;
    let context = make_operation_context(&session, &request.request_id, &request.agent_id);
    kernel.begin_session_request(&context, OperationKind::ToolCall, true)?;
    Ok(session)
}

fn security_context(
    session: &SessionId,
    request: &ToolCallRequest,
    tenant: &str,
) -> TestResult<SecurityInvocationContext> {
    fn invalid(error: impl std::fmt::Debug) -> String {
        format!("{error:?}")
    }
    Ok(SecurityInvocationContext::v1(
        SecurityInvocationContextV1::new(
            chio_security_types::ports::TenantId::new(tenant).map_err(invalid)?,
            chio_security_types::ports::SessionId::new(session.as_str()).map_err(invalid)?,
            chio_security_types::PrincipalId::new(request.agent_id.as_str()).map_err(invalid)?,
            chio_security_types::ports::IsolationEpochId::new("isolation-entry-test")
                .map_err(invalid)?,
            chio_security_types::ports::LineageId::new(request.capability.id.as_str())
                .map_err(invalid)?,
            1,
        ),
    ))
}

#[test]
fn evaluation_tenant_comes_only_from_the_authenticated_session() -> TestResult {
    let (kernel, _agent, capability) = entry_kernel();

    // Without a session the call is a local system call with no tenant.
    let local = make_request("entry-local", &capability, "read_file", "srv-a");
    let response = kernel.evaluate_tool_call_blocking(&local)?;
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(response.receipt.tenant_id, None);

    // The authenticated session supplies the tenant.
    let request = make_request("entry-tenant", &capability, "read_file", "srv-a");
    let session = tracked_session(
        &kernel,
        &request,
        Some(oauth_auth_with_enterprise_tenant("tenant-a")),
    )?;
    assert_eq!(
        kernel.sync_session_tenant(&request, &session, None)?,
        "tenant-a"
    );
    // The session negotiated no filesystem roots.
    let response = kernel.evaluate_tool_call_sync_with_session_context(
        &request,
        Some(&[]),
        None,
        Some(&session),
    )?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(response.receipt.tenant_id.as_deref(), Some("tenant-a"));

    // Caller input naming another tenant cannot select it.
    let other = make_request("entry-other-tenant", &capability, "read_file", "srv-a");
    let session = tracked_session(
        &kernel,
        &other,
        Some(oauth_auth_with_enterprise_tenant("tenant-a")),
    )?;
    let named = security_context(&session, &other, "tenant-b")?;
    assert!(matches!(
        kernel.sync_session_tenant(&other, &session, Some(&named)),
        Err(KernelError::GuardDenied(_))
    ));
    let matching = security_context(&session, &other, "tenant-a")?;
    assert_eq!(
        kernel.sync_session_tenant(&other, &session, Some(&matching))?,
        "tenant-a"
    );

    // A session naming the reserved local-system tenant is refused.
    let receipts = kernel.receipt_log().len();
    let reserved = make_request("entry-reserved-tenant", &capability, "read_file", "srv-a");
    let session = tracked_session(
        &kernel,
        &reserved,
        Some(oauth_auth_with_enterprise_tenant(LOCAL_SYSTEM_TENANT_ID)),
    )?;
    assert!(matches!(
        kernel.evaluate_tool_call_sync_with_session_context(&reserved, None, None, Some(&session)),
        Err(KernelError::DurableAdmission(_))
    ));
    let snapshot = kernel.authority_snapshot();
    let refused = KernelError::from(AdmissionOperationError::ReservedLocalSystemTenant);
    assert!(matches!(
        EvaluationAuthority::authenticated(&snapshot, LOCAL_SYSTEM_TENANT_ID),
        Err(error) if error.to_string() == refused.to_string()
    ));
    assert!(EvaluationAuthority::authenticated(&snapshot, "").is_err());

    // An unauthenticated session has no tenant to supply.
    let anonymous = make_request("entry-anonymous", &capability, "read_file", "srv-a");
    let session = tracked_session(&kernel, &anonymous, None)?;
    assert!(matches!(
        kernel.evaluate_tool_call_sync_with_session_context(&anonymous, None, None, Some(&session)),
        Err(KernelError::GuardDenied(_))
    ));
    assert_eq!(kernel.receipt_log().len(), receipts);
    Ok(())
}

// Rotates the kernel's authorities from inside the tool call, after admission
// and before the receipt is signed.
struct RotatingServer {
    kernel: Arc<OnceLock<std::sync::Weak<ChioKernel>>>,
}

#[async_trait::async_trait]
impl ToolServerConnection for RotatingServer {
    fn server_id(&self) -> &str {
        "srv-rotate"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["read_file".to_string()]
    }

    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        let kernel = self
            .kernel
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| KernelError::Internal("rotating server has no kernel".into()))?;
        let current = kernel.authority_snapshot();
        let next = KernelAuthorities::derive_local(&LocalRootSeed::new([97; 32]))
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        kernel
            .reload_authorities(
                &current,
                Arc::new(next),
                &Default::default(),
                &Default::default(),
                current.capability_trust_roots(),
            )
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        Ok(serde_json::json!({"tool": tool_name, "echo": arguments}))
    }
}

#[test]
fn evaluation_uses_the_entry_snapshot_after_a_mid_call_rotation() -> TestResult {
    let cell = Arc::new(OnceLock::new());
    // The rotated local authorities carry no Checkpoint slot.
    let mut config = make_config();
    config.checkpoint_batch_size = 0;
    let mut kernel = make_kernel(config);
    kernel.register_tool_server(Box::new(RotatingServer {
        kernel: cell.clone(),
    }));
    let agent = make_keypair();
    let scope = make_scope(vec![make_grant("srv-rotate", "read_file")]);
    let capability = make_pinned_capability(&kernel, &agent, scope, 300);
    let kernel = Arc::new(kernel);
    cell.set(Arc::downgrade(&kernel))
        .map_err(|_| "kernel cell already set")?;
    let entry = kernel.authority_snapshot();
    let entry_receipt = entry
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .ok_or("missing entry Receipt slot")?;

    let request = make_request("entry-rotation", &capability, "read_file", "srv-rotate");
    let response = kernel.evaluate_tool_call_blocking(&request)?;

    let rotated = kernel.authority_snapshot();
    let rotated_receipt = rotated
        .authorities()
        .key_id(AuthorityRole::Receipt)
        .ok_or("missing rotated Receipt slot")?;
    // Every later check and the receipt use the snapshot taken at entry.
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert!(!Arc::ptr_eq(&entry, &rotated));
    assert_ne!(entry_receipt, rotated_receipt);
    assert_eq!(response.receipt.signer, entry_receipt);
    Ok(())
}

#[test]
fn evaluation_purpose_is_fixed_by_the_entry_point() -> TestResult {
    let (mut kernel, _agent, capability) = entry_kernel();
    install_strict_nonce_store(&mut kernel);

    // The reserving entry point only reserves: it mints a nonce and never
    // dispatches or settles, and a presented nonce cannot turn it into a resume.
    let request = make_request("entry-reserve", &capability, "read_file", "srv-a");
    let reserved = kernel.authorize_tool_call_reserving_blocking_with_metadata(&request, None)?;
    assert_eq!(reserved.verdict, Verdict::Allow, "{:?}", reserved.reason);
    assert_eq!(reserved.output, None);
    let nonce = reserved
        .execution_nonce
        .clone()
        .ok_or("reservation mints a nonce")?;
    let mut presented = request.clone();
    presented.execution_nonce = Some(*nonce);
    let receipts = kernel.receipt_log().len();
    assert!(matches!(
        kernel.authorize_tool_call_reserving_blocking_with_metadata(&presented, None),
        Err(KernelError::ReservingAuthorizationRejectsPresentedNonce)
    ));
    assert_eq!(kernel.receipt_log().len(), receipts);

    // The ordinary entry point on the same request kind dispatches the tool.
    let (ordinary, _agent, capability) = entry_kernel();
    let request = make_request("entry-ordinary", &capability, "read_file", "srv-a");
    let response = ordinary.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert!(response.output.is_some());
    Ok(())
}
