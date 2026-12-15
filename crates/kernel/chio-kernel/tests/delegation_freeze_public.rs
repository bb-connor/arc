#[path = "support/checkpoint_pins.rs"]
mod checkpoint_pins;
#[path = "support/receipt_trust.rs"]
mod receipt_trust;
#[path = "support/role_authorities.rs"]
mod role_authorities;
#[path = "delegation_freeze_public/support.rs"]
mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chio_kernel::{
    KernelError, NestedFlowBridge, ReceiptStore, SecurityInvocationContext,
    SecurityInvocationContextV1, ToolCallRequest, ToolServerConnection,
};
use chio_security_types::ports::{IsolationEpochId, LineageId, SessionId, TenantId};
use chio_security_types::PrincipalId;
use support::*;

#[test]
fn delegation_from_a_frozen_bound_root_cannot_subscribe_a_live_session() -> TestResult {
    let mut fixture = Fixture::new()?;
    let parent = fixture.recorded_bound_root(FROZEN)?;
    let token = fixture.delegated_from(&parent, "child-frozen-subscription")?;
    let session = fixture.open_for(&token)?;
    let authority = fixture.install()?;
    let result =
        fixture
            .kernel
            .subscribe_session_resource(&session, &token, &token.subject.to_hex(), URI);
    let expected = format!(
        "delegated capability omits the tenant and lineage binding of ancestor {}",
        parent.id
    );
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceDenied(reason)) if *reason == expected),
        "a frozen bound root cannot be extended through delegation: {result:?}"
    );
    assert!(!fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    assert!(
        authority.queries()?.is_empty(),
        "the ancestor binding refusal precedes delegation freeze admission"
    );
    Ok(())
}

#[test]
fn configured_freeze_authority_refuses_delegation_without_signed_binding() -> TestResult {
    let mut fixture = Fixture::new()?;
    let token = fixture.delegated("child-unbound-configured")?;
    let session = fixture.open_for(&token)?;
    fixture.install()?;
    let result =
        fixture
            .kernel
            .subscribe_session_resource(&session, &token, &token.subject.to_hex(), URI);
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceDenied(reason))
            if reason == "signed tenant and lineage binding is required for delegation admission"),
        "configured authority cannot classify an unbound delegation as standalone: {result:?}"
    );
    assert!(!fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    Ok(())
}

#[test]
fn delegation_refuses_missing_signed_ancestor_evidence() -> TestResult {
    let mut fixture = Fixture::new()?;
    let token = fixture.delegated("child-missing-ancestor-evidence")?;
    let session = fixture.open_for(&token)?;
    fixture.install()?;
    fixture.omit_ancestor_evidence()?;
    let result =
        fixture
            .kernel
            .subscribe_session_resource(&session, &token, &token.subject.to_hex(), URI);
    let expected = format!(
        "capability root snapshot {} has no signed token evidence",
        fixture.root.id
    );
    assert!(
        matches!(&result, Err(KernelError::GuardDenied(reason)) if *reason == expected),
        "delegation requires its signed ancestor evidence: {result:?}"
    );
    assert!(!fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    Ok(())
}

#[test]
fn standalone_unbound_delegation_can_subscribe_without_an_authority() -> TestResult {
    let fixture = Fixture::new()?;
    let token = fixture.delegated("child-unbound-standalone")?;
    let session = fixture.open_for(&token)?;
    fixture
        .kernel
        .subscribe_session_resource(&session, &token, &token.subject.to_hex(), URI)?;
    assert!(fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    Ok(())
}

#[test]
fn already_issued_roots_are_unchanged_by_a_delegation_freeze() -> TestResult {
    for bound in [false, true] {
        let mut fixture = Fixture::new()?;
        let token = if bound {
            fixture.bound_root()?
        } else {
            fixture.root.clone()
        };
        let session = fixture.open_for(&token)?;
        let authority = fixture.install()?;
        fixture.kernel.subscribe_session_resource(
            &session,
            &token,
            &token.subject.to_hex(),
            URI,
        )?;
        assert!(fixture
            .kernel
            .session_has_resource_subscription(&session, URI)?);
        fixture.kernel.register_delegation_parent(&token)?;
        assert!(
            authority.queries()?.is_empty(),
            "an already issued root is not a Delegate operation"
        );
    }
    Ok(())
}

#[test]
fn delegation_from_a_frozen_bound_root_cannot_be_registered_as_a_parent() -> TestResult {
    let mut fixture = Fixture::new()?;
    let parent = fixture.recorded_bound_root(FROZEN)?;
    let token = fixture.delegated_from(&parent, "child-frozen-parent-registration")?;
    assert!(fixture.store.get_capability_snapshot(&token.id)?.is_none());
    let authority = fixture.install()?;
    let result = fixture.kernel.register_delegation_parent(&token);
    let expected = format!(
        "delegated capability omits the tenant and lineage binding of ancestor {}",
        parent.id
    );
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceDenied(reason)) if *reason == expected),
        "public parent registration must reject the frozen root's delegation: {result:?}"
    );
    assert!(
        fixture.store.get_capability_snapshot(&token.id)?.is_none(),
        "denied registration cannot retain an accepted child snapshot"
    );
    assert!(authority.queries()?.is_empty());
    Ok(())
}

struct CountingEchoServer(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl ToolServerConnection for CountingEchoServer {
    fn server_id(&self) -> &str {
        SERVER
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
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(arguments)
    }
}

/// The local Capability slot pins no workload identity, so a directly bound
/// token presented with its exact invocation context must still fail closed.
#[test]
fn public_tool_invocation_refuses_a_bound_capability_without_a_pinned_workload() -> TestResult {
    let mut fixture = Fixture::new()?;
    let token = fixture.bound_root()?;
    let _session = fixture.open_for(&token)?;
    let binding = token.security_binding()?.ok_or("missing signed binding")?;
    let invocations = Arc::new(AtomicUsize::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(CountingEchoServer(invocations.clone())));
    let context = SecurityInvocationContext::v1(SecurityInvocationContextV1::new(
        TenantId::new(binding.tenant_id)?,
        SessionId::new(binding.session_id)?,
        PrincipalId::new(binding.principal_id)?,
        IsolationEpochId::new(binding.isolation_epoch_id)?,
        LineageId::new(binding.lineage_id)?,
        binding.context_generation,
    ));
    let request = ToolCallRequest {
        request_id: "public-bound-root-tool".into(),
        agent_id: token.subject.to_hex(),
        capability: token,
        tool_name: "echo".into(),
        server_id: SERVER.into(),
        arguments: serde_json::json!({"message": "checked public tool path"}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };
    let result = fixture
        .kernel
        .evaluate_tool_call_blocking_with_security_context(&request, &context);
    assert!(
        matches!(
            &result,
            Err(KernelError::GuardDenied(reason))
                if reason == "capability carries a workload binding but no workload authority is pinned"
        ),
        "the public evaluator must refuse a bound token without a pinned workload: {result:?}"
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unbound_child_of_a_bound_parent_is_denied_without_an_authority() -> TestResult {
    let fixture = Fixture::new()?;
    let parent = fixture.recorded_bound_root(SIBLING)?;
    let token = fixture.delegated_from(&parent, "child-unbound-under-bound")?;
    let session = fixture.open_for(&token)?;
    let result =
        fixture
            .kernel
            .subscribe_session_resource(&session, &token, &token.subject.to_hex(), URI);
    let expected = format!(
        "delegated capability omits the tenant and lineage binding of ancestor {}",
        parent.id
    );
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceDenied(reason)) if *reason == expected),
        "an unbound child cannot drop its parent binding: {result:?}"
    );
    assert!(!fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    Ok(())
}

#[test]
fn unbound_intermediate_cannot_hide_a_frozen_root_binding() -> TestResult {
    let mut fixture = Fixture::new()?;
    let root = fixture.recorded_bound_root(FROZEN)?;
    let (intermediate, holder) =
        fixture.delegated_by(&root, &fixture.root_holder, "intermediate-unbound")?;
    fixture
        .store
        .record_capability_snapshot(&intermediate, Some(&root.id))?;
    let (leaf, _) = fixture.delegated_by(&intermediate, &holder, "leaf-unbound-intermediate")?;
    let session = fixture.open_for(&leaf)?;
    let authority = fixture.install()?;
    let result =
        fixture
            .kernel
            .subscribe_session_resource(&session, &leaf, &leaf.subject.to_hex(), URI);
    let expected = format!(
        "delegated capability omits the tenant and lineage binding of ancestor {}",
        root.id
    );
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceDenied(reason)) if *reason == expected),
        "an unbound intermediate must not hide the root binding: {result:?}"
    );
    assert!(authority.queries()?.is_empty());
    assert!(!fixture
        .kernel
        .session_has_resource_subscription(&session, URI)?);
    Ok(())
}
