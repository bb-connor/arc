use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chio_core::{
    capability::{
        attenuation::{scope_hash, ScopeHash},
        governance::{
            GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
            GovernedTransactionIntent,
        },
        scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    },
    AuthorityRole, Keypair, RoleSigner,
};
use chio_kernel::{
    AuthorityProfile, ChioKernel, KernelAuthorities, KernelAuthoritiesSpec, KernelConfig,
    KernelError, NestedFlowBridge, ToolCallRequest, ToolInvocationCost, ToolServerConnection,
    Verdict, DEFAULT_CHECKPOINT_BATCH_SIZE, DEFAULT_MAX_STREAM_DURATION_SECS,
    DEFAULT_MAX_STREAM_TOTAL_BYTES,
};
use chio_store_sqlite::SqliteGovernedApprovalReplayStore;
use chio_test_support::prelude::*;

struct CostServer {
    id: String,
}

#[async_trait::async_trait]
impl ToolServerConnection for CostServer {
    fn server_id(&self) -> &str {
        &self.id
    }

    fn tool_names(&self) -> Vec<String> {
        vec!["compute".to_string()]
    }

    async fn invoke(
        &self,
        _tool_name: &str,
        _arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(serde_json::json!({"result": "ok"}))
    }

    async fn invoke_with_cost(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        bridge: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<(serde_json::Value, Option<ToolInvocationCost>), KernelError> {
        let value = self.invoke(tool_name, arguments, bridge).await?;
        Ok((
            value,
            Some(ToolInvocationCost {
                units: 1,
                currency: "USD".to_string(),
                breakdown: None,
            }),
        ))
    }
}

/// The kernel pins its own Capability issuer's scope root, so chain binding
/// resolves the issued grant against an operator-installed root.
fn kernel_config(
    authorities: Arc<KernelAuthorities>,
    issuer: chio_core::KeyId,
    root: ScopeHash,
) -> KernelConfig {
    KernelConfig {
        authorities,
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: [(issuer, root)].into(),
        max_delegation_depth: 5,
        policy_hash: "governed-approval-replay-test".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .test_expect("time is after the Unix epoch")
        .as_secs()
}

#[test]
fn governed_dispatch_replay_is_denied_after_store_reopen() {
    let tempdir = tempfile::tempdir().test_expect("tempdir creates");
    let path = tempdir.path().join("governed-approval-replay.sqlite3");
    let server = "durable-approval-replay-server";
    let tool = "compute";
    let kernel_keypair = Arc::new(Keypair::generate());
    let issuer = kernel_keypair.public_key();
    let approver_keypair = Arc::new(Keypair::generate());
    let approver = approver_keypair.public_key();
    let fresh = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
    let authorities = Arc::new(
        KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: fresh(AuthorityRole::Receipt),
                dispatch: fresh(AuthorityRole::Dispatch),
                capability: RoleSigner::new(AuthorityRole::Capability, kernel_keypair),
                checkpoint: Some(fresh(AuthorityRole::Checkpoint)),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )
        .test_expect("install disjoint kernel signing slots"),
    );
    let approval_signer = RoleSigner::new(AuthorityRole::Subject, approver_keypair);
    let tenant = "durable-approval-replay-tenant";
    let agent = Keypair::generate();
    let subject = agent.public_key();

    let amount = MonetaryAmount {
        units: 10,
        currency: "USD".to_string(),
    };
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: server.to_string(),
            tool_name: tool.to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![
                Constraint::GovernedIntentRequired,
                Constraint::RequireApprovalAbove { threshold_units: 1 },
            ],
            max_invocations: None,
            max_cost_per_invocation: Some(amount.clone()),
            max_total_cost: Some(MonetaryAmount {
                units: 100,
                currency: "USD".to_string(),
            }),
            dpop_required: None,
        }],
        ..ChioScope::default()
    };
    let root = scope_hash(&scope).test_expect("issuer scope root hashes");

    let mut first_kernel = ChioKernel::new_with_clock(
        kernel_config(authorities.clone(), issuer.id(), root.clone()),
        chio_test_support::clock::clock(),
    )
    .test_expect("first kernel installs the configured authorities");
    first_kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
    first_kernel
        .set_governed_approval_policy(tenant.to_string(), vec![approver.clone()])
        .test_expect("approval policy configures");
    first_kernel.set_governed_approval_replay_store(Box::new(
        SqliteGovernedApprovalReplayStore::open(&path).test_expect("replay store opens"),
    ));

    let capability = first_kernel
        .issue_capability(&subject, scope, 300)
        .test_expect("capability issues");
    assert_eq!(capability.subject, subject.id());
    assert_eq!(capability.issuer, issuer.id());
    assert_ne!(capability.issuer, approver.id());
    assert_ne!(capability.subject, approver.id());
    let request_id = "durable-approval-replay-request";
    let intent = GovernedTransactionIntent {
        id: "durable-approval-replay-intent".to_string(),
        server_id: server.to_string(),
        tool_name: tool.to_string(),
        purpose: "prove replay marker survives restart".to_string(),
        max_amount: Some(amount),
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: Default::default(),
    };
    let mut request = ToolCallRequest {
        request_id: request_id.to_string(),
        capability,
        tool_name: tool.to_string(),
        server_id: server.to_string(),
        agent_id: subject.id().to_hex(),
        arguments: serde_json::json!({"operation": "settle"}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: Some(intent),
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
    };

    let bound_intent = first_kernel
        .bind_tool_approval_intent(&request)
        .test_expect("approval intent binds the exact invocation");
    let now = now_secs();
    let approval_token = GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: format!("approval-{request_id}"),
            approver: approver.id(),
            subject: subject.id(),
            governed_intent_hash: bound_intent
                .binding_hash()
                .test_expect("bound intent hashes"),
            request_id: request_id.to_string(),
            threshold_proposal_hash: None,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(300),
            decision: GovernedApprovalDecision::Approved,
        },
        &approval_signer,
    )
    .test_expect("approval token signs");
    request.governed_intent = Some(bound_intent);
    request.approval_token = Some(approval_token);

    let pre_dispatch_denial = first_kernel
        .evaluate_tool_call_blocking(&request)
        .test_expect("missing server denial evaluates");
    assert_eq!(pre_dispatch_denial.verdict, Verdict::Deny);
    assert!(
        pre_dispatch_denial
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("not registered")),
        "{:?}",
        pre_dispatch_denial.reason
    );
    first_kernel.register_tool_server(Box::new(CostServer {
        id: server.to_string(),
    }));

    let first_response = first_kernel
        .evaluate_tool_call_blocking(&request)
        .test_expect("first dispatch evaluates");
    assert_eq!(
        first_response.verdict,
        Verdict::Allow,
        "{}",
        first_response
            .reason
            .as_deref()
            .unwrap_or("kernel supplied no reason")
    );
    drop(first_kernel);

    let mut reopened_kernel = ChioKernel::new_with_clock(
        kernel_config(authorities, issuer.id(), root),
        chio_test_support::clock::clock(),
    )
    .test_expect("reopened kernel reinstalls the same authorities");
    reopened_kernel.enable_unsafe_ephemeral_financial_dispatch_for_development();
    reopened_kernel
        .set_governed_approval_policy(tenant.to_string(), vec![approver])
        .test_expect("approval policy restores");
    reopened_kernel.set_governed_approval_replay_store(Box::new(
        SqliteGovernedApprovalReplayStore::open(&path).test_expect("replay store reopens"),
    ));
    reopened_kernel.register_tool_server(Box::new(CostServer {
        id: server.to_string(),
    }));

    let replay_response = reopened_kernel
        .evaluate_tool_call_blocking(&request)
        .test_expect("replay dispatch evaluates");
    assert_eq!(replay_response.verdict, Verdict::Deny);
    assert!(replay_response
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("approval token has already been consumed")));
}
