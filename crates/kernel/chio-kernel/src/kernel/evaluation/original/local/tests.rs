use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::execution_nonce::{
    mint_execution_nonce, ExecutionNonceConfig, InMemoryExecutionNonceStore, NonceBinding,
};
use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
use crate::kernel::evaluation::original::tests::kernel_for_policy;
use crate::kernel::{Guard, GuardContext, GuardDecision};
use crate::{NestedFlowBridge, ToolCallOutput, Verdict};
use chio_core_types::capability::supplemental_authorization::OpaqueSupplementalAuthorization;
use chio_core_types::crypto::Keypair;
use chio_core_types::receipt::decision::ToolCallAction;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Echo(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl ToolServerConnection for Echo {
    fn server_id(&self) -> &str {
        "docs"
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["read".into()]
    }

    async fn invoke(
        &self,
        _tool: &str,
        arguments: serde_json::Value,
        _bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        if arguments.get("suspend").is_some() {
            std::future::pending::<()>().await;
        }
        Ok(arguments)
    }
}

fn policy() -> ChioScope {
    plain_evaluation_scope("docs", "read", None)
}

fn host(root: Option<&ChioScope>) -> TestResult<(ChioKernel, Arc<AtomicUsize>)> {
    let mut kernel = kernel_for_policy(root)?;
    let calls = Arc::new(AtomicUsize::new(0));
    kernel.register_tool_server(Box::new(Echo(calls.clone())));
    Ok((kernel, calls))
}

const INVALID_CALL: &str = "expected a fresh call under the local boot enrollment";

// Assert the exact local-path refusal, not just that one happened.
#[track_caller]
fn assert_invalid_call<T>(result: Result<T, KernelError>) {
    match result {
        Err(KernelError::InvalidConstraint(reason)) => assert_eq!(reason, INVALID_CALL),
        Err(error) => panic!("expected {INVALID_CALL:?}, got {error:?}"),
        Ok(_) => panic!("accepted, expected {INVALID_CALL:?}"),
    }
}

#[track_caller]
fn assert_untrusted<T>(result: Result<T, KernelError>) {
    match result {
        Err(KernelError::UntrustedIssuer) => {}
        Err(error) => panic!("expected UntrustedIssuer, got {error:?}"),
        Ok(_) => panic!("accepted, expected UntrustedIssuer"),
    }
}

fn enrollment(
    kernel: &mut ChioKernel,
    subject: &PublicKey,
) -> Result<CapabilityToken, KernelError> {
    kernel.enroll_local_tool_calls(subject, policy(), 300, "docs-", 2)
}

fn enroll(kernel: &mut ChioKernel, subject: &PublicKey) -> TestResult<ToolCallRequest> {
    Ok(ToolCallRequest {
        request_id: "docs-0".into(),
        capability: enrollment(kernel, subject)?,
        tool_name: "read".into(),
        server_id: "docs".into(),
        agent_id: subject.id().to_hex(),
        arguments: serde_json::json!({"page": 3}),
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
    })
}

#[test]
fn boot_needs_a_disjoint_subject_and_independent_literal_unbudgeted_root() -> TestResult {
    let subject = Keypair::generate().public_key();
    let other = plain_evaluation_scope("docs", "write", None);
    for root in [None, Some(&other)] {
        let (mut kernel, _) = host(root)?;
        assert_untrusted(enrollment(&mut kernel, &subject));
    }
    // A budgeted root is not the literal unbudgeted root; a wildcard is never
    // eligible, whatever its root.
    for (scope, untrusted) in [
        (plain_evaluation_scope("docs", "read", Some(1)), true),
        (plain_evaluation_scope("docs", "*", None), false),
    ] {
        let (mut kernel, _) = host(Some(&scope))?;
        let refused = kernel.enroll_local_tool_calls(&subject, scope, 300, "docs-", 2);
        if untrusted {
            assert_untrusted(refused);
        } else {
            assert_invalid_call(refused);
        }
    }
    let (mut kernel, _) = host(Some(&policy()))?;
    let snapshot = kernel.authority_snapshot();
    for (_, slot) in snapshot.authorities().slot_keys() {
        assert_untrusted(enrollment(&mut kernel, slot));
    }
    assert_invalid_call(kernel.enroll_local_tool_calls(&subject, policy(), 300, "docs-", 0));
    enroll(&mut kernel, &subject)?;
    assert_invalid_call(enrollment(&mut kernel, &subject));
    Ok(())
}

#[tokio::test]
async fn one_dispatch_per_index_with_exact_arguments_and_no_recycling() -> TestResult {
    let (mut kernel, calls) = host(Some(&policy()))?;
    let subject = Keypair::generate().public_key();
    let mut request = enroll(&mut kernel, &subject)?;
    request.request_id = "docs-2".into();
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    request.request_id = "docs-1".into();
    let (a, b) = tokio::join!(
        kernel.evaluate_local_tool_call(&request),
        kernel.evaluate_local_tool_call(&request)
    );
    let response = match (a, b) {
        (Ok(response), Err(KernelError::InvalidConstraint(_)))
        | (Err(KernelError::InvalidConstraint(_)), Ok(response)) => response,
        _ => return Err("expected exactly one accepted evaluation".into()),
    };
    assert_eq!(response.verdict, Verdict::Allow);
    assert_eq!(response.request_id, request.request_id);
    assert_eq!(
        response.output,
        Some(ToolCallOutput::Value(request.arguments.clone()))
    );
    assert!(response.execution_nonce.is_none());
    request.arguments = serde_json::json!({"page": 4});
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_invalid_call(enrollment(&mut kernel, &subject));
    request.request_id = "docs-0".into();
    assert_eq!(
        kernel.evaluate_local_tool_call(&request).await?.verdict,
        Verdict::Allow
    );
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn fresh_token_even_at_equal_clocks_and_identical_keys() -> TestResult {
    let _clock = chio_test_support::clock::scope_unix_secs(1_800_000_000);
    let subject = Keypair::generate().public_key();
    let (mut first, _) = host(Some(&policy()))?;
    let old = enroll(&mut first, &subject)?;
    let (mut next, calls) = host(Some(&policy()))?;
    assert_invalid_call(next.evaluate_local_tool_call(&old).await);
    let fresh = enroll(&mut next, &subject)?;
    assert_eq!(old.capability.issued_at, fresh.capability.issued_at);
    assert_eq!(old.capability.issuer, fresh.capability.issuer);
    assert_ne!(old.capability.id, fresh.capability.id);
    assert_invalid_call(next.evaluate_local_tool_call(&old).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        next.evaluate_local_tool_call(&fresh).await?.verdict,
        Verdict::Allow
    );
    Ok(())
}

#[tokio::test]
async fn wrong_token_subject_target_extensions_or_tenant_do_not_claim_the_id() -> TestResult {
    let (mut kernel, calls) = host(Some(&policy()))?;
    let subject = Keypair::generate().public_key();
    let request = enroll(&mut kernel, &subject)?;
    let snapshot = kernel.authority_snapshot();
    let other = kernel.issue_capability(&subject, policy(), 300)?;
    let mut changed = request.clone();
    changed.capability.signature = other.signature;
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.agent_id = Keypair::generate().public_key().id().to_hex();
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.tool_name = "write".into();
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.capability.scope_attenuations = Some(Vec::new());
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.capability.keys = Some(Default::default());
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.supplemental_authorization = Some(OpaqueSupplementalAuthorization {
        signed_extension: "Zm9v".into(),
    });
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.federated_origin_kernel_id = Some("remote".into());
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    let mut changed = request.clone();
    changed.execution_nonce = Some(mint_execution_nonce(
        &snapshot,
        NonceBinding {
            subject_id: request.agent_id.clone(),
            request_id: request.request_id.clone(),
            capability_id: request.capability.id.clone(),
            tool_server: request.server_id.clone(),
            tool_name: request.tool_name.clone(),
            parameter_hash: ToolCallAction::from_parameters(request.arguments.clone())?
                .parameter_hash,
        },
        &ExecutionNonceConfig::default(),
        i64::try_from(request.capability.issued_at)?,
    )?);
    assert_invalid_call(kernel.evaluate_local_tool_call(&changed).await);
    {
        let _tenant =
            kernel.scope_receipt_tenant_id_for_request(&request.request_id, Some("tenant".into()));
        assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        kernel.evaluate_local_tool_call(&request).await?.verdict,
        Verdict::Allow
    );
    Ok(())
}

#[tokio::test]
async fn rotation_server_replacement_and_new_admission_requirements_close_the_path() -> TestResult {
    let subject = Keypair::generate().public_key();
    let (mut kernel, calls) = host(Some(&policy()))?;
    let request = enroll(&mut kernel, &subject)?;
    let original = kernel.authority_snapshot();
    // Even reinstalling the same keys and policy cannot replace the snapshot.
    kernel.reload_authorities(
        &original,
        Arc::new(KernelAuthorities::derive_local(&LocalRootSeed::new(
            [61; 32],
        ))?),
        &Default::default(),
        &Default::default(),
        original.capability_trust_roots(),
    )?;
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let (mut kernel, calls) = host(Some(&policy()))?;
    let request = enroll(&mut kernel, &subject)?;
    kernel.register_tool_server(Box::new(Echo(calls.clone())));
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let (mut kernel, calls) = host(Some(&policy()))?;
    let request = enroll(&mut kernel, &subject)?;
    kernel.configure_durable_admission(DurableAdmissionMode::All, false)?;
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let (mut kernel, calls) = host(Some(&policy()))?;
    let request = enroll(&mut kernel, &subject)?;
    kernel.set_execution_nonce_store(
        ExecutionNonceConfig::default(),
        Box::new(InMemoryExecutionNonceStore::new(8)),
    );
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    Ok(())
}

struct DenyGuard(Arc<AtomicUsize>);

impl Guard for DenyGuard {
    fn name(&self) -> &str {
        "deny-local-test"
    }

    fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
        crate::GuardEvidenceDeclaration::SAFE
    }

    fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<GuardDecision, KernelError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(GuardDecision::deny(Vec::new()))
    }
}

#[tokio::test]
async fn stop_revocation_and_guards_still_own_denials() -> TestResult {
    let subject = Keypair::generate().public_key();
    let (mut kernel, calls) = host(Some(&policy()))?;
    let guards = Arc::new(AtomicUsize::new(0));
    kernel.add_guard(Box::new(DenyGuard(guards.clone())));
    let mut request = enroll(&mut kernel, &subject)?;
    kernel.emergency_stop("test stop")?;
    let stopped = kernel.evaluate_local_tool_call(&request).await?;
    assert_eq!(
        stopped.client_denial(),
        Some(crate::ClientDenialCode::EmergencyStop)
    );
    assert_eq!(guards.load(Ordering::Relaxed), 0);
    kernel.emergency_resume()?;
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    request.request_id = "docs-1".into();
    assert_eq!(
        kernel.evaluate_local_tool_call(&request).await?.verdict,
        Verdict::Deny
    );
    assert_eq!(guards.load(Ordering::Relaxed), 1);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let (mut kernel, calls) = host(Some(&policy()))?;
    let request = enroll(&mut kernel, &subject)?;
    kernel.revoke_capability(&request.capability.id)?;
    assert_eq!(
        kernel.evaluate_local_tool_call(&request).await?.verdict,
        Verdict::Deny
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_a_polled_evaluation_cannot_reopen_its_id() -> TestResult {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut kernel, calls) = host(Some(&policy()))?;
    let mut request = enroll(&mut kernel, &Keypair::generate().public_key())?;
    request.arguments = serde_json::json!({"suspend": true});
    let mut evaluation = Box::pin(kernel.evaluate_local_tool_call(&request));
    assert!(evaluation
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    drop(evaluation);
    let before = calls.load(Ordering::Relaxed);
    request.arguments = serde_json::json!({"page": 5});
    assert_invalid_call(kernel.evaluate_local_tool_call(&request).await);
    assert_eq!(calls.load(Ordering::Relaxed), before);
    Ok(())
}
