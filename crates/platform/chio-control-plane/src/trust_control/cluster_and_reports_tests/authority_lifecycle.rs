//! Lifecycle transitions must change real admission through both peer consumers.
use super::*;
use chio_kernel::{
    CapabilityAuthority, KernelError, ToolCallRequest, ToolServerConnection, Verdict,
};
use chio_security_types::clock::{Clock, ClockError, ClockReading};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct FaultClock {
    failed: AtomicBool,
    inner: Arc<dyn Clock>,
}
impl Clock for FaultClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        if self.failed.load(Ordering::SeqCst) {
            Err(ClockError::Unavailable)
        } else {
            self.inner.read()
        }
    }
}

struct Effects(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl ToolServerConnection for Effects {
    fn server_id(&self) -> &str {
        "test-server"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["echo".into()]
    }
    async fn invoke(
        &self,
        _: &str,
        arguments: Value,
        _: Option<&mut dyn chio_kernel::NestedFlowBridge>,
    ) -> Result<Value, KernelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(arguments)
    }
}

fn request(capability: &CapabilityToken, id: &str) -> ToolCallRequest {
    ToolCallRequest {
        request_id: id.into(),
        capability: capability.clone(),
        tool_name: "echo".into(),
        server_id: "test-server".into(),
        agent_id: capability.subject.to_hex(),
        arguments: json!({"message":"authorized"}),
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

fn full_import(
    phase: &str,
    pair: &super::authority_replication::AdmittedReplicationPair,
    follower: &SqliteCapabilityAuthority,
    template: &Value,
    signed: AuthoritySnapshotView,
) -> Result<(), CliError> {
    let prior_authority = follower.snapshot()?;
    pair.refresh_transport_context()?;
    assert_eq!(
        follower.snapshot()?,
        prior_authority,
        "transport contact must not pre-import the {phase} authority state"
    );
    let state = &pair.follower.state;
    let mut full: ClusterStateSnapshotResponse = serde_json::from_value(template.clone())?;
    full.authority = Some(signed);
    let before = cluster_consensus_and_authority_lease_view(state);
    let outcome = apply_cluster_snapshot(state, &pair.source.url, full);
    if let Err(error) = &outcome {
        let after = cluster_consensus_and_authority_lease_view(state);
        eprintln!("full import phase={phase}; before={before:?}; after={after:?}; error={error:?}");
    }
    outcome
}

#[test]
fn kg2_build_kernel_follows_both_import_paths_and_retains_receipt_evidence() -> TestResult {
    let root = chio_test_support::private_tempdir()?;
    let source = SqliteCapabilityAuthority::open(root.path().join("source.db"))?;
    let follower_path = root.path().join("follower.db");
    let follower = SqliteCapabilityAuthority::open(&follower_path)?;
    let recovery = Keypair::generate();
    let anchor = source
        .initialize_replication_with_recovery("live-admission", Some(&recovery.public_key()))?;
    follower.pin_replication_anchor(&anchor)?;
    let pair = super::authority_replication::AdmittedReplicationPair::new(
        root.path().join("source.db"),
        follower_path.clone(),
    );
    let state = pair.follower.state.clone();
    let template = serde_json::to_value(build_cluster_state_snapshot(&state)?)?;
    let policy = root.path().join("kernel.yaml");
    std::fs::write(
        &policy,
        "kernel:\n  allow_ephemeral_receipt_log: true\n  allow_ephemeral_revocation_store: true\n",
    )?;
    let admission = crate::DurableAdmissionRuntime::open(
        &root.path().join("admission.db"),
        &crate::test_keys::durable_kernel_keypair().public_key(),
    )?;
    let receipt_signer = crate::test_keys::durable_kernel_keypair();
    let mut kernel = crate::build_kernel(crate::policy::load_policy(&policy)?, &receipt_signer);
    admission.attach(&mut kernel, None)?;
    let fault = Arc::new(FaultClock {
        failed: AtomicBool::new(false),
        inner: chio_test_support::clock::clock(),
    });
    kernel.set_capability_authority(Box::new(SqliteCapabilityAuthority::open_with_clock(
        &follower_path,
        fault.clone(),
    )?));
    let effects = Arc::new(AtomicUsize::new(0));
    kernel.register_tool_server(Box::new(Effects(effects.clone())));
    let scope: ChioScope = serde_json::from_value(json!({"grants":[{
        "server_id":"test-server", "tool_name":"echo", "operations":["invoke"], "constraints":[]
    }], "resource_grants":[], "prompt_grants":[]}))?;
    let subject = Keypair::generate().public_key();
    let a = source.issue_capability(&subject, scope.clone(), 300)?;
    let allowed = kernel.evaluate_tool_call_blocking(&request(&a, "before-rotation"))?;
    assert_eq!(allowed.verdict, Verdict::Allow, "{:?}", allowed.reason);
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    source.rotate()?;
    let rotation = source.signed_snapshot()?;
    super::authority_replication::pull_snapshot(&state, &rotation)?;
    assert_eq!(
        kernel
            .evaluate_tool_call_blocking(&request(&a, "during-grace"))?
            .verdict,
        Verdict::Allow
    );
    assert_eq!(effects.load(Ordering::SeqCst), 2);
    let b = source.issue_capability(&subject, scope.clone(), 300)?;
    source.retire_issuer(&a.issuer)?;
    full_import(
        "retired-issuer",
        &pair,
        &follower,
        &template,
        source.signed_snapshot()?,
    )?;
    let denied = kernel.evaluate_tool_call_blocking(&request(&a, "retired"))?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("issuer lifecycle denied")));
    assert_eq!(effects.load(Ordering::SeqCst), 2);
    assert!(allowed.receipt.verify_integrity_embedded_key()?);
    assert_eq!(
        kernel
            .evaluate_tool_call_blocking(&request(&b, "new-head"))?
            .verdict,
        Verdict::Allow
    );
    source.revoke_issuer(&a.issuer)?;
    super::authority_replication::pull_snapshot(&state, &source.signed_snapshot()?)?;
    for full in [false, true] {
        let result = if full {
            full_import(
                "replayed-rotation",
                &pair,
                &follower,
                &template,
                rotation.clone(),
            )
        } else {
            super::authority_replication::pull_snapshot(&state, &rotation)
        };
        assert!(
            matches!(result, Err(CliError::AuthorityStore(chio_kernel::AuthorityStoreError::Fence(message))) if message == "authority replay regression")
        );
    }
    source.recover_authority(&recovery)?;
    full_import(
        "recovered-authority",
        &pair,
        &follower,
        &template,
        source.signed_snapshot()?,
    )?;
    let denied = kernel.evaluate_tool_call_blocking(&request(&b, "revoked-by-recovery"))?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("issuer lifecycle denied")));
    assert_eq!(effects.load(Ordering::SeqCst), 3);
    let c = source.issue_capability(&subject, scope, 300)?;
    assert_eq!(
        kernel
            .evaluate_tool_call_blocking(&request(&c, "recovered-head"))?
            .verdict,
        Verdict::Allow
    );
    assert_eq!(effects.load(Ordering::SeqCst), 4);
    fault.failed.store(true, Ordering::SeqCst);
    let denied = kernel.evaluate_tool_call_blocking(&request(&c, "failed-authority-clock"))?;
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("trusted clock unavailable")));
    assert_eq!(effects.load(Ordering::SeqCst), 4);
    assert!(allowed.receipt.verify_integrity_embedded_key()?);
    Ok(())
}
