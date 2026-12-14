//! End-to-end integration tests for the Chio runtime stack.
//!
//! Each test exercises the full pipeline: kernel + guards + capability
//! validation + receipt signing, all in-process with no I/O.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use chio_core::capability::{
    attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
    scope::{ChioScope, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::{AuthorityRole, KeySet, Keypair, PublicKey, RoleSigner};
use chio_core::receipt::evidence::{CapabilitySnapshot, CapabilitySnapshotProvenance};
use chio_core::receipt::{body::ChioReceipt, lineage::ChildRequestReceipt};
use chio_guards::{ForbiddenPathGuard, GuardPipeline, ShellCommandGuard};
use chio_kernel::{
    AuthorityProfile, ChioKernel, Guard, GuardContext, GuardDecision, KernelAuthorities,
    KernelAuthoritiesSpec, KernelConfig, KernelError, ReceiptStore, ReceiptStoreError,
    ToolCallOutput, ToolCallRequest, ToolServerConnection, Verdict,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

struct InMemoryReceiptStore {
    snapshots: Mutex<HashMap<String, CapabilitySnapshot>>,
}

impl InMemoryReceiptStore {
    fn new() -> Self {
        Self {
            snapshots: Mutex::new(HashMap::new()),
        }
    }
}

impl ReceiptStore for InMemoryReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<
        chio_kernel::receipt_store::OpeningStatus,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &chio_kernel::receipt_store::OpeningReadScope,
    ) -> Result<
        chio_kernel::receipt_store::OpeningState,
        chio_kernel::receipt_store::ReceiptStoreError,
    > {
        Ok(chio_kernel::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), chio_kernel::receipt_store::ReceiptStoreError> {
        Err(chio_kernel::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, _receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        Ok(())
    }

    fn append_child_receipt(
        &self,
        _receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Ok(())
    }

    fn record_capability_snapshot(
        &self,
        token: &CapabilityToken,
        parent_capability_id: Option<&str>,
    ) -> Result<(), ReceiptStoreError> {
        let snapshot = CapabilitySnapshot {
            capability_id: token.id.clone(),
            subject_key: token.subject.to_hex(),
            issuer_key: token.issuer.to_hex(),
            issued_at: token.issued_at,
            expires_at: token.expires_at,
            grants_json: serde_json::to_string(&token.scope)?,
            delegation_depth: token.delegation_chain.len() as u64,
            parent_capability_id: parent_capability_id.map(ToOwned::to_owned),
            federated_parent_capability_id: None,
            provenance: CapabilitySnapshotProvenance::SignedToken,
            signed_capability: Some(token.clone()),
        };
        self.snapshots
            .lock()
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?
            .insert(snapshot.capability_id.clone(), snapshot);
        Ok(())
    }

    fn get_capability_snapshot(
        &self,
        capability_id: &str,
    ) -> Result<Option<CapabilitySnapshot>, ReceiptStoreError> {
        Ok(self
            .snapshots
            .lock()
            .map_err(|error| ReceiptStoreError::Conflict(error.to_string()))?
            .get(capability_id)
            .cloned())
    }
}

// Test helpers

/// A kernel with role-separated authorities and the keys a verifier pins
/// from the fixture configuration. Nothing is pinned from a receipt.
struct Fixture {
    kernel: ChioKernel,
    /// Receipt-role key: the only key kernel receipts verify under.
    receipt_pin: PublicKey,
    /// Dispatch-role key: a kernel key of another role.
    dispatch_pin: PublicKey,
    /// The operator-pinned capability issuer the kernel signs with. Tests
    /// keep it to sign tokens outside the kernel.
    capability_issuer: Arc<Keypair>,
}

impl Fixture {
    fn capability_signer(&self) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Capability, self.capability_issuer.clone())
    }

    /// Verify a kernel receipt under the independently pinned Receipt key.
    fn receipt_verifies(&self, receipt: &ChioReceipt) -> bool {
        receipt
            .verify_signature(&self.receipt_pin)
            .expect("receipt signer is the pinned Receipt key")
    }
}

fn subject_signer(subject: Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Subject, Arc::new(subject))
}

/// Build a kernel with separate Receipt, Dispatch and Capability keys.
fn kernel_fixture() -> Fixture {
    let receipt = Arc::new(Keypair::generate());
    let dispatch = Arc::new(Keypair::generate());
    let capability_issuer = Arc::new(Keypair::generate());
    let receipt_pin = receipt.public_key();
    let dispatch_pin = dispatch.public_key();
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, receipt),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, dispatch),
            capability: RoleSigner::new(AuthorityRole::Capability, capability_issuer.clone()),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )
    .expect("install kernel authorities");
    let config = KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: BTreeMap::new(),
        capability_issuers: KeySet::from_untrusted_keys([capability_issuer.public_key()])
            .expect("pin capability issuer"),
        capability_trust_roots: BTreeMap::new(),
        max_delegation_depth: 5,
        policy_hash: "e2e-test-policy".to_string(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        // No Checkpoint slot is installed, so checkpointing stays off.
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    };
    let mut kernel = ChioKernel::new(config).expect("build kernel");
    kernel.register_tool_server(Box::new(EchoServer("srv")));
    Fixture {
        kernel,
        receipt_pin,
        dispatch_pin,
        capability_issuer,
    }
}

/// Create a kernel with the default guard pipeline (forbidden_path +
/// shell_command + egress_allowlist) and an echo tool server on "srv".
fn make_kernel_with_guards() -> Fixture {
    let mut fixture = kernel_fixture();
    fixture
        .kernel
        .set_receipt_store(Box::new(InMemoryReceiptStore::new()))
        .unwrap();
    fixture
        .kernel
        .add_guard(Box::new(GuardPipeline::default_pipeline()));
    fixture
}

/// Create a bare kernel (no guards) with an echo tool server on "srv".
fn make_kernel_bare() -> Fixture {
    let mut fixture = kernel_fixture();
    fixture
        .kernel
        .set_receipt_store(Box::new(InMemoryReceiptStore::new()))
        .unwrap();
    fixture
}

/// Issue a capability from the kernel granting wildcard access on "srv".
fn issue_wildcard_cap(kernel: &ChioKernel, agent_pk: &chio_core::PublicKey) -> CapabilityToken {
    kernel
        .issue_capability(
            agent_pk,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "*".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            300,
        )
        .expect("issue wildcard cap")
}

/// Issue a capability scoped to a single tool on "srv".
fn issue_tool_cap(
    kernel: &ChioKernel,
    agent_pk: &chio_core::PublicKey,
    tool: &str,
    ttl: u64,
) -> CapabilityToken {
    kernel
        .issue_capability(
            agent_pk,
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: tool.to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            ttl,
        )
        .expect("issue tool cap")
}

/// Build a ToolCallRequest.
fn make_request(
    id: &str,
    cap: &CapabilityToken,
    tool: &str,
    args: serde_json::Value,
) -> ToolCallRequest {
    ToolCallRequest {
        request_id: id.to_string(),
        capability: cap.clone(),
        tool_name: tool.to_string(),
        server_id: "srv".to_string(),
        agent_id: cap.subject.to_hex(),
        arguments: args,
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
    }
}

// Mock tool server
/// A tool server that echoes its inputs back as the result.
struct EchoServer(&'static str);

#[async_trait::async_trait]
impl ToolServerConnection for EchoServer {
    fn server_id(&self) -> &str {
        self.0
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["*".to_string()]
    }
    async fn invoke(
        &self,
        tool_name: &str,
        arguments: serde_json::Value,
        _nested_flow_bridge: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        Ok(serde_json::json!({
            "tool": tool_name,
            "echo": arguments,
        }))
    }
}

// Test: Happy path -- allowed tool call
#[tokio::test]
async fn full_flow_allowed_tool_call() {
    let fixture = make_kernel_with_guards();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_tool_cap(kernel, &agent_kp.public_key(), "echo", 300);

    let req = make_request(
        "req-happy",
        &cap,
        "echo",
        serde_json::json!({"message": "hello chio"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    // The call should be allowed.
    assert_eq!(resp.verdict, Verdict::Allow);
    assert!(resp.output.is_some(), "allowed call should have a result");
    assert!(resp.reason.is_none(), "allowed call should have no reason");

    // The result should echo back the arguments.
    match resp.output.unwrap() {
        ToolCallOutput::Value(result) => {
            assert_eq!(result["tool"], "echo");
            assert_eq!(result["echo"]["message"], "hello chio");
        }
        other => panic!("unexpected tool output: {other:?}"),
    }

    // The receipt should be Allow and its signature should verify.
    assert!(resp.receipt.is_allowed());
    assert!(
        fixture.receipt_verifies(&resp.receipt),
        "receipt signature must verify"
    );
    assert_eq!(resp.receipt.capability_id, cap.id);
}

// Test: Denied by guard -- forbidden path
#[tokio::test]
async fn full_flow_denied_by_forbidden_path() {
    let fixture = make_kernel_with_guards();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_wildcard_cap(kernel, &agent_kp.public_key());

    let req = make_request(
        "req-forbidden",
        &cap,
        "read_file",
        serde_json::json!({"path": "/etc/shadow"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    assert_eq!(resp.verdict, Verdict::Deny);
    assert!(resp.output.is_none());
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("forbidden") || reason.contains("denied"),
        "expected denial by forbidden_path guard, got: {reason}"
    );

    // The receipt should be Deny and its signature should still verify.
    assert!(resp.receipt.is_denied());
    assert!(
        fixture.receipt_verifies(&resp.receipt),
        "deny receipt signature must verify"
    );
}

// Test: Denied by guard -- dangerous shell command
#[tokio::test]
async fn full_flow_denied_shell_command() {
    let fixture = make_kernel_with_guards();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_wildcard_cap(kernel, &agent_kp.public_key());

    let req = make_request(
        "req-shell",
        &cap,
        "bash",
        serde_json::json!({"command": "rm -rf /"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("shell") || reason.contains("denied"),
        "expected denial by shell_command guard, got: {reason}"
    );
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Denied by capability -- wrong tool
#[tokio::test]
async fn full_flow_denied_wrong_tool() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();

    // Capability grants "echo" only.
    let cap = issue_tool_cap(kernel, &agent_kp.public_key(), "echo", 300);

    // Try to call "filesystem" instead.
    let req = make_request(
        "req-wrong-tool",
        &cap,
        "filesystem",
        serde_json::json!({"path": "/tmp/test"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("not in capability scope"),
        "expected out-of-scope denial, got: {reason}"
    );
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Denied by capability -- expired
#[tokio::test]
async fn full_flow_denied_expired_capability() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cap = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-expired".to_string(),
            issuer: fixture.capability_issuer.public_key().id(),
            subject: agent_kp.public_key().id(),
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "echo".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            issued_at: now.saturating_sub(2),
            expires_at: now.saturating_sub(1),
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        },
        &fixture.capability_signer(),
    )
    .expect("sign expired capability");

    let req = make_request(
        "req-expired",
        &cap,
        "echo",
        serde_json::json!({"message": "too late"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("expired"),
        "expected expiration denial, got: {reason}"
    );
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Revocation cascade
#[tokio::test]
async fn full_flow_revocation_cascade() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_a_kp = Keypair::generate();
    let agent_b_kp = Keypair::generate();

    // Issue cap A so the kernel has seen agent_a as a valid subject.
    // cap_a is not used directly; the point is to revoke its capability ID
    // and see the cascade affect cap_b's delegation chain.
    let cap_a = kernel
        .issue_capability(
            &agent_a_kp.public_key(),
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "*".to_string(),
                    operations: vec![Operation::Invoke, Operation::Delegate],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            300,
        )
        .expect("issue delegable cap");

    // Register cap_a as a budget parent so cap_b's sibling-sum budget admission
    // can resolve its delegated parent. Without it the delegated call is denied
    // ("parent capability ... is not registered") before the revocation logic
    // under test is reached.
    kernel
        .register_budget_parent(cap_a.id.clone(), 10_000)
        .expect("register cap_a as budget parent");

    // Build a delegated capability B: issued by the CA (kernel) to agent_b,
    // but with a delegation chain showing that agent_a delegated to agent_b.
    // Derive the child window from the authenticated parent. Reading the wall
    // clock again can cross a second boundary after cap_a is issued, which
    // would make a fresh 300-second child outlive the parent by one second and
    // turn this revocation test into an invalid-chain test.
    let delegation_timestamp = cap_a.issued_at;

    let link_body = DelegationLinkBody {
        capability_id: cap_a.id.clone(),
        delegator: agent_a_kp.public_key().id(),
        delegatee: agent_b_kp.public_key().id(),
        attenuations: vec![],
        timestamp: delegation_timestamp,
        scope_hash: scope_hash(&cap_a.scope).expect("hash delegated parent scope"),
        aggregate_budget: None,
        cumulative_approval: None,
    };
    let link = DelegationLink::sign(link_body, &subject_signer(agent_a_kp.clone()))
        .expect("sign delegation link");

    let cap_b_body = CapabilityTokenBody {
        id: format!("cap-delegated-{delegation_timestamp}"),
        issuer: fixture.capability_issuer.public_key().id(),
        subject: agent_b_kp.public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "*".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: delegation_timestamp,
        expires_at: cap_a.expires_at,
        delegation_chain: vec![link],
        aggregate_invocation_budget: None,
    };
    let cap_b = CapabilityToken::sign(cap_b_body, &fixture.capability_signer())
        .expect("sign delegated cap");

    // Before revocation, B should work.
    let req_ok = ToolCallRequest {
        request_id: "req-cascade-ok".to_string(),
        capability: cap_b.clone(),
        tool_name: "echo".to_string(),
        server_id: "srv".to_string(),
        agent_id: agent_b_kp.public_key().id().to_hex(),
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
        arguments: serde_json::json!({"msg": "before revocation"}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
    };
    let resp_ok = kernel.evaluate_tool_call(&req_ok).await.unwrap();
    assert_eq!(
        resp_ok.verdict,
        Verdict::Allow,
        "B should work before A is revoked; reason: {:?}",
        resp_ok.reason
    );

    // Revoke A's capability ID; descendants should now fail via the chain entry.
    kernel.revoke_capability(&cap_a.id).unwrap();

    // Now B should be denied because its delegation chain ancestor is revoked.
    let req_revoked = ToolCallRequest {
        request_id: "req-cascade-revoked".to_string(),
        capability: cap_b,
        tool_name: "echo".to_string(),
        server_id: "srv".to_string(),
        agent_id: agent_b_kp.public_key().id().to_hex(),
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
        arguments: serde_json::json!({"msg": "after revocation"}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
    };
    let resp_revoked = kernel.evaluate_tool_call(&req_revoked).await.unwrap();

    assert_eq!(resp_revoked.verdict, Verdict::Deny);
    let reason = resp_revoked.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("revoked"),
        "expected delegation chain revocation, got: {reason}"
    );
    assert!(resp_revoked.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp_revoked.receipt));
}

// Test: Receipt chain integrity
#[tokio::test]
async fn full_flow_receipt_chain() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_wildcard_cap(kernel, &agent_kp.public_key());

    // Make 3 sequential tool calls.
    for i in 0..3 {
        let req = make_request(
            &format!("req-chain-{i}"),
            &cap,
            "echo",
            serde_json::json!({"seq": i}),
        );
        let resp = kernel.evaluate_tool_call(&req).await.unwrap();
        assert_eq!(resp.verdict, Verdict::Allow, "call {i} should succeed");
    }

    // Collect all 3 receipts from the kernel's receipt log.
    let log = kernel.receipt_log();
    let receipts = log.receipts();
    assert_eq!(receipts.len(), 3, "should have exactly 3 receipts");

    // Verify each receipt.
    for (i, receipt) in receipts.iter().enumerate() {
        // Signature must verify.
        assert!(
            fixture.receipt_verifies(receipt),
            "receipt {i} signature must verify"
        );

        // Each receipt references the correct capability.
        assert_eq!(
            receipt.capability_id, cap.id,
            "receipt {i} must reference the issued capability"
        );
    }

    // Timestamps must be monotonically non-decreasing.
    for i in 1..receipts.len() {
        assert!(
            receipts[i].timestamp >= receipts[i - 1].timestamp,
            "receipt {} timestamp ({}) must be >= receipt {} timestamp ({})",
            i,
            receipts[i].timestamp,
            i - 1,
            receipts[i - 1].timestamp,
        );
    }
}

// Test: Guard pipeline fail-closed
#[tokio::test]
async fn full_flow_guard_error_fails_closed() {
    let mut fixture = make_kernel_bare();

    // Register a guard that always returns an error.
    struct BrokenGuard;
    impl Guard for BrokenGuard {
        fn name(&self) -> &str {
            "broken-guard"
        }
        fn evidence_declaration(&self) -> chio_kernel::GuardEvidenceDeclaration {
            chio_kernel::GuardEvidenceDeclaration::SAFE
        }
        fn evaluate(&self, _ctx: &GuardContext) -> Result<GuardDecision, KernelError> {
            Err(KernelError::Internal("simulated guard failure".to_string()))
        }
    }
    fixture.kernel.add_guard(Box::new(BrokenGuard));
    let kernel = &fixture.kernel;

    let agent_kp = Keypair::generate();
    let cap = issue_wildcard_cap(kernel, &agent_kp.public_key());

    let req = make_request(
        "req-broken",
        &cap,
        "echo",
        serde_json::json!({"message": "should be denied"}),
    );

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    // The guard errored, so the kernel must deny (fail-closed).
    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("fail-closed"),
        "expected fail-closed denial, got: {reason}"
    );
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Multiple guard types in pipeline
#[tokio::test]
async fn full_flow_guard_pipeline_mixed_verdicts() {
    // No receipt store: the kernel keeps its ephemeral receipt log.
    let mut fixture = kernel_fixture();

    // Add only the forbidden-path and shell-command guards.
    let mut pipeline = GuardPipeline::new();
    pipeline.add(Box::new(ForbiddenPathGuard::new()));
    pipeline.add(Box::new(ShellCommandGuard::new()));
    fixture.kernel.add_guard(Box::new(pipeline));
    let kernel = &fixture.kernel;

    let agent_kp = Keypair::generate();
    let cap = issue_wildcard_cap(kernel, &agent_kp.public_key());

    // A benign echo call should pass both guards.
    let req_ok = make_request(
        "req-mixed-ok",
        &cap,
        "echo",
        serde_json::json!({"data": "safe"}),
    );
    let resp_ok = kernel.evaluate_tool_call(&req_ok).await.unwrap();
    assert_eq!(resp_ok.verdict, Verdict::Allow);
    assert!(fixture.receipt_verifies(&resp_ok.receipt));

    // A call with a forbidden path should be denied.
    let req_bad = make_request(
        "req-mixed-bad",
        &cap,
        "read_file",
        serde_json::json!({"path": "/etc/passwd"}),
    );
    let resp_bad = kernel.evaluate_tool_call(&req_bad).await.unwrap();
    assert_eq!(resp_bad.verdict, Verdict::Deny);
    assert!(resp_bad.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp_bad.receipt));
}

// Test: Receipt signature verified against the pinned Receipt key
#[tokio::test]
async fn full_flow_receipt_verified_against_kernel_pk() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_tool_cap(kernel, &agent_kp.public_key(), "echo", 300);

    let req = make_request("req-pk-check", &cap, "echo", serde_json::json!({"x": 1}));
    let resp = kernel.evaluate_tool_call(&req).await.unwrap();

    // The receipt names the Receipt key by id, not the capability issuer.
    assert_eq!(resp.receipt.signer, fixture.receipt_pin.id());
    assert_ne!(
        resp.receipt.signer,
        fixture.capability_issuer.public_key().id()
    );

    // And it verifies under the key pinned from the fixture configuration.
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Invocation budget exhaustion
#[tokio::test]
async fn full_flow_budget_exhaustion() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();

    // Issue a capability with max_invocations = 2.
    let cap = kernel
        .issue_capability(
            &agent_kp.public_key(),
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "echo".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: Some(2),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            300,
        )
        .expect("issue budgeted cap");

    // First two calls succeed.
    for i in 0..2 {
        let req = make_request(
            &format!("req-budget-{i}"),
            &cap,
            "echo",
            serde_json::json!({"i": i}),
        );
        let resp = kernel.evaluate_tool_call(&req).await.unwrap();
        assert_eq!(resp.verdict, Verdict::Allow, "call {i} should succeed");
        assert!(fixture.receipt_verifies(&resp.receipt));
    }

    // Third call should be denied due to budget exhaustion.
    let req = make_request("req-budget-2", &cap, "echo", serde_json::json!({"i": 2}));
    let resp = kernel.evaluate_tool_call(&req).await.unwrap();
    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("budget"),
        "expected budget exhaustion, got: {reason}"
    );
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: Direct capability revocation
#[tokio::test]
async fn full_flow_direct_revocation() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_tool_cap(kernel, &agent_kp.public_key(), "echo", 300);

    // First call succeeds.
    let req1 = make_request(
        "req-rev-1",
        &cap,
        "echo",
        serde_json::json!({"msg": "before"}),
    );
    let resp1 = kernel.evaluate_tool_call(&req1).await.unwrap();
    assert_eq!(resp1.verdict, Verdict::Allow);

    // Revoke the capability.
    kernel.revoke_capability(&cap.id).unwrap();

    // Second call should be denied.
    let req2 = make_request(
        "req-rev-2",
        &cap,
        "echo",
        serde_json::json!({"msg": "after"}),
    );
    let resp2 = kernel.evaluate_tool_call(&req2).await.unwrap();
    assert_eq!(resp2.verdict, Verdict::Deny);
    let reason = resp2.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("revoked"),
        "expected revocation denial, got: {reason}"
    );
    assert!(fixture.receipt_verifies(&resp2.receipt));
}

// Test: Untrusted issuer rejected
#[tokio::test]
async fn full_flow_untrusted_issuer() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let rogue_kp = Keypair::generate();
    let agent_kp = Keypair::generate();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Forge a capability signed by a rogue key (not trusted by the kernel).
    let body = CapabilityTokenBody {
        id: "cap-rogue".to_string(),
        issuer: rogue_kp.public_key().id(),
        subject: agent_kp.public_key().id(),
        scope: ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "*".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            ..ChioScope::default()
        },
        issued_at: now,
        expires_at: now + 300,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let forged_cap = CapabilityToken::sign(
        body,
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(rogue_kp)),
    )
    .expect("sign forged cap");

    let req = ToolCallRequest {
        request_id: "req-rogue".to_string(),
        capability: forged_cap,
        tool_name: "echo".to_string(),
        server_id: "srv".to_string(),
        agent_id: agent_kp.public_key().id().to_hex(),
        model_metadata: None,
        federated_origin_kernel_id: None,
        declassification_grant: None,
        arguments: serde_json::json!({}),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
    };

    let resp = kernel.evaluate_tool_call(&req).await.unwrap();
    assert_eq!(resp.verdict, Verdict::Deny);
    let reason = resp.reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("not a trusted CA"),
        "expected untrusted issuer denial, got: {reason}"
    );
    assert!(fixture.receipt_verifies(&resp.receipt));
}

// Test: a kernel receipt does not verify under a kernel key of another role
#[tokio::test]
async fn wrong_role_kernel_receipt_is_refused() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_kp = Keypair::generate();
    let cap = issue_tool_cap(kernel, &agent_kp.public_key(), "echo", 300);

    let allowed = kernel
        .evaluate_tool_call(&make_request(
            "req-role-allow",
            &cap,
            "echo",
            serde_json::json!({"x": 1}),
        ))
        .await
        .unwrap();
    let denied = kernel
        .evaluate_tool_call(&make_request(
            "req-role-deny",
            &cap,
            "filesystem",
            serde_json::json!({"x": 2}),
        ))
        .await
        .unwrap();
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(denied.verdict, Verdict::Deny);

    for receipt in [&allowed.receipt, &denied.receipt] {
        assert!(fixture.receipt_verifies(receipt));
        for other_role_key in [
            fixture.capability_issuer.public_key(),
            fixture.dispatch_pin.clone(),
        ] {
            assert!(
                !matches!(receipt.verify_signature(&other_role_key), Ok(true)),
                "a receipt must not verify under a non-Receipt kernel key"
            );
        }
    }
}

// Test: a delegated token whose subject is not the link's delegatee is refused
#[tokio::test]
async fn substituted_delegation_subject_is_refused() {
    let fixture = make_kernel_bare();
    let kernel = &fixture.kernel;
    let agent_a_kp = Keypair::generate();
    let agent_b_kp = Keypair::generate();
    let agent_c_kp = Keypair::generate();

    let cap_a = kernel
        .issue_capability(
            &agent_a_kp.public_key(),
            ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "*".to_string(),
                    operations: vec![Operation::Invoke, Operation::Delegate],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            300,
        )
        .expect("issue delegable cap");
    kernel
        .register_budget_parent(cap_a.id.clone(), 10_000)
        .expect("register cap_a as budget parent");

    // A delegates to B, but the child token names C as its subject.
    let link = DelegationLink::sign(
        DelegationLinkBody {
            capability_id: cap_a.id.clone(),
            delegator: agent_a_kp.public_key().id(),
            delegatee: agent_b_kp.public_key().id(),
            attenuations: vec![],
            timestamp: cap_a.issued_at,
            scope_hash: scope_hash(&cap_a.scope).expect("hash delegated parent scope"),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &subject_signer(agent_a_kp.clone()),
    )
    .expect("sign delegation link");
    let substituted = CapabilityToken::sign(
        CapabilityTokenBody {
            id: format!("cap-substituted-{}", cap_a.issued_at),
            issuer: fixture.capability_issuer.public_key().id(),
            subject: agent_c_kp.public_key().id(),
            scope: ChioScope {
                grants: vec![ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "*".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: None,
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                }],
                ..ChioScope::default()
            },
            issued_at: cap_a.issued_at,
            expires_at: cap_a.expires_at,
            delegation_chain: vec![link],
            aggregate_invocation_budget: None,
        },
        &fixture.capability_signer(),
    )
    .expect("sign substituted cap");

    let resp = kernel
        .evaluate_tool_call(&make_request(
            "req-substituted-subject",
            &substituted,
            "echo",
            serde_json::json!({"msg": "substituted"}),
        ))
        .await
        .unwrap();
    assert_eq!(resp.verdict, Verdict::Deny);
    assert!(resp.receipt.is_denied());
    assert!(fixture.receipt_verifies(&resp.receipt));
}
