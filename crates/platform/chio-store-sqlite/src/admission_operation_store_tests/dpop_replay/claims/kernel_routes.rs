//! Configured kernel routes against physical SQLite custody. The activated
//! volatile source is destroyed before any invocation is allowed to begin.
use super::*;
use chio_core::capability::scope::{ChioScope, Operation, ToolGrant};
use chio_kernel::{
    ChioKernel, KernelConfig, NestedFlowBridge, ToolCallRequest, ToolServerConnection, Verdict,
};
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_kernel::test_support::RetainedTestOrigins;
use std::sync::atomic::{AtomicUsize, Ordering};

#[path = "kernel_routes/authenticated_caller.rs"]
mod authenticated_caller;
#[path = "kernel_routes/boundaries.rs"]
mod boundaries;
#[path = "kernel_routes/composition.rs"]
mod composition;
#[path = "kernel_routes/configuration.rs"]
mod configuration;
#[path = "kernel_routes/lifecycle.rs"]
mod lifecycle;
#[path = "kernel_routes/nested_session.rs"]
mod nested_session;
#[path = "kernel_routes/recovery.rs"]
mod recovery;

struct Server(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl ToolServerConnection for Server {
    fn server_id(&self) -> &str {
        "dpop-server"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["tool".into()]
    }
    fn tool_is_read_only(&self, _: &str) -> bool {
        true
    }
    async fn invoke(
        &self,
        _: &str,
        _: serde_json::Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> Result<serde_json::Value, KernelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ok": true}))
    }
}

/// The kernel's fixed Capability-role key. Tests that edit an issued
/// capability re-sign it with this same key.
fn capability_signer() -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::Capability,
        Arc::new(Keypair::from_seed(&[0x63; 32])),
    )
}

/// The route agent. Every route kernel pins it as the DPoP Subject, so a
/// reopened kernel verifies the same proofs.
fn route_agent() -> Keypair {
    Keypair::from_seed(&[0x64; 32])
}

/// `origins` is the host custody of retained tool originals. Pass the same
/// instance to every kernel that reopens one serving store.
fn kernel(
    fixture: &Fixture,
    signer: Keypair,
    origins: &Arc<RetainedTestOrigins>,
) -> AnchoredTestResult<ChioKernel> {
    let authorities = chio_kernel::KernelAuthorities::new(
        chio_kernel::KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(signer)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(Keypair::generate())),
            capability: capability_signer(),
            checkpoint: Some(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(Keypair::generate()),
            )),
            finding_pool: None,
            exempt_dsse: None,
        },
        chio_kernel::AuthorityProfile::Local,
    )?;
    let mut kernel = ChioKernel::new_with_clock(
        KernelConfig {
            authorities: Arc::new(authorities),
            verify_only_keys: std::collections::BTreeMap::from([(
                AuthorityRole::Subject,
                chio_core::crypto::KeySet::from_untrusted_keys([route_agent().public_key()])?,
            )]),
            capability_issuers: Default::default(),
            capability_trust_roots: Default::default(),
            max_delegation_depth: 5,
            policy_hash: super::super::retained_request::original_policy_hash(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            checkpoint_batch_size: chio_kernel::DEFAULT_CHECKPOINT_BATCH_SIZE,
            retention_config: None,
            memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
            deadlines: chio_kernel::HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    )?;
    kernel.set_durable_admission_store(
        Arc::new(fixture.store.clone()),
        Arc::new(fixture.authority.tool_outcome_store()),
        fixture.fence.clone(),
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(fixture.authority.budget_store()));
    Ok(kernel)
}

/// The operator policy every route request is issued under. Tests pin it
/// independently of any submitted token, including after a kernel reopen.
fn policy_scope(limits: &[u32]) -> ChioScope {
    ChioScope {
        grants: limits
            .iter()
            .map(|limit| ToolGrant {
                server_id: "dpop-server".into(),
                tool_name: "tool".into(),
                operations: vec![Operation::Invoke],
                constraints: vec![],
                max_invocations: Some(*limit),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: Some(true),
            })
            .collect(),
        ..Default::default()
    }
}

struct Route {
    fixture: Fixture,
    domain: DpopReplayAuthority,
    signer: Keypair,
    agent: Keypair,
    kernel: ChioKernel,
    calls: Arc<AtomicUsize>,
    origins: Arc<RetainedTestOrigins>,
}
impl Route {
    fn new() -> AnchoredTestResult<Self> {
        let fixture = fixture_real_time();
        let source = Source::new(&fixture, false)?;
        let domain = activate(&fixture, &source)?;
        drop(source);
        let signer = Keypair::generate();
        let origins = RetainedTestOrigins::new();
        let mut kernel = kernel(&fixture, signer.clone(), &origins)?;
        kernel.set_operation_owned_dpop_authority(domain.clone())?;
        let calls = Arc::new(AtomicUsize::new(0));
        kernel.register_tool_server(Box::new(Server(calls.clone())));
        Ok(Self {
            fixture,
            domain,
            signer,
            agent: route_agent(),
            kernel,
            calls,
            origins,
        })
    }

    fn request(&self, id: &str, limits: &[u32]) -> AnchoredTestResult<ToolCallRequest> {
        let scope = policy_scope(limits);
        crate::test_authority::pin_capability_scope(&self.kernel, &scope)?;
        let capability = self.kernel.issue_capability(
            &self.agent.public_key(),
            scope,
            300,
        )?;
        let arguments = serde_json::json!({"record": id});
        let proof = sign_dpop_proof(
            DpopProofBody {
                schema: DPOP_SCHEMA.into(),
                replay_authority: self.domain.proof_authority(),
                capability_id: capability.id.clone(),
                tool_server: "dpop-server".into(),
                tool_name: "tool".into(),
                action_hash: sha256_hex(&canonical_json_bytes(&arguments)?),
                nonce: format!("sqlite-dpop-proof-{id}"),
                issued_at: now_ms() / 1000,
                agent_key_id: self.agent.public_key().id(),
            },
            &RoleSigner::new(AuthorityRole::Subject, Arc::new(self.agent.clone())),
        )?;
        Ok(serde_json::from_value(serde_json::json!({
            "request_id": id, "capability": capability, "agent_id": self.agent.public_key().id().to_hex(),
            "server_id": "dpop-server", "tool_name": "tool", "arguments": arguments, "dpop_proof": proof,
        }))?)
    }

    /// Reopen the serving owner and a kernel with the original signer and
    /// DPoP authority, as a host restart does. Startup recovery is not run.
    fn restarted(self) -> AnchoredTestResult<Self> {
        let Fixture {
            _temp,
            database,
            lock_root,
            authority,
            store,
            ..
        } = self.fixture;
        drop(self.kernel);
        drop(store);
        drop(authority);
        let authority = crate::test_authority::open_serving(&database, &lock_root)?;
        let fixture = Fixture {
            store: authority.admission_operation_store(),
            fence: authority.mutation_fence(),
            authority,
            _temp,
            database,
            lock_root,
            _clock: None,
        };
        let mut kernel = kernel(&fixture, self.signer.clone(), &self.origins)?;
        kernel.set_operation_owned_dpop_authority(self.domain.clone())?;
        kernel.register_tool_server(Box::new(Server(self.calls.clone())));
        Ok(Self {
            fixture,
            domain: self.domain,
            signer: self.signer,
            agent: self.agent,
            kernel,
            calls: self.calls,
            origins: self.origins,
        })
    }

    fn history(
        &self,
        request: &ToolCallRequest,
    ) -> AnchoredTestResult<(AdmissionOperationV1, Vec<DpopReplayClaimHistoryV1>)> {
        let id: String = self.fixture.store.connection()?.query_row(
            "SELECT operation_id FROM admission_operations WHERE request_id = ?1",
            [&request.request_id],
            |row| row.get(0),
        )?;
        self.fixture
            .store
            .load_dpop_replay_claim_history(
                &AdmissionOperationId::from_persisted(id)?,
                &self.fixture.fence,
                now_ms(),
            )?
            .ok_or_else(|| "operation absent".into())
    }

    fn counts(&self) -> AnchoredTestResult<(i64, i64)> {
        Ok(self.fixture.store.connection()?.query_row("SELECT (SELECT COUNT(*) FROM dpop_replay_claim_episodes), (SELECT COUNT(*) FROM budget_authorization_holds)", [], |row| Ok((row.get(0)?, row.get(1)?)))?)
    }
}

#[test]
fn configured_v2_dispatch_claims_before_budget_and_never_uses_retired_legacy_cache(
) -> AnchoredTestResult {
    let route = Route::new()?;
    let request = route.request("normal-dpop", &[1])?;
    let response = route.kernel.evaluate_tool_call_blocking(&request)?;
    assert_eq!(response.verdict, Verdict::Allow, "{:?}", response.reason);
    assert_eq!(route.calls.load(Ordering::SeqCst), 1);
    let (operation, history) = route.history(&request)?;
    assert!(operation.state().is_terminal());
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].disposition,
        DpopReplayClaimDisposition::RetainedAfterDispatchCommit
    );
    assert_eq!(
        history[0].intent.credential().proof_digest().as_str(),
        sha256_hex(&canonical_json_bytes(
            request.dpop_proof.as_ref().ok_or("proof absent")?
        )?)
    );
    let (claim_sequence, budget_sequence): (i64, i64) = route.fixture.store.connection()?.query_row(
        "SELECT (SELECT MIN(commit_sequence) FROM admission_operation_commits WHERE mutation_kind = 'dpop_replay_claim'), (SELECT MIN(commit_sequence) FROM admission_operation_commits WHERE mutation_kind = 'participant_update')", [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    assert!(claim_sequence < budget_sequence);
    let _ = route.kernel.evaluate_tool_call_blocking(&request);
    assert_eq!(route.calls.load(Ordering::SeqCst), 1);
    assert_eq!(route.history(&request)?.1.len(), 1);
    let mut replay = request.clone();
    replay.request_id = "same-proof-new-operation".into();
    let response = route.kernel.evaluate_tool_call_blocking(&replay)?;
    assert_eq!(response.verdict, Verdict::Deny, "{:?}", response.reason);
    assert_eq!(route.calls.load(Ordering::SeqCst), 1);
    assert_eq!(route.counts()?, (1, 1));
    Ok(())
}

#[test]
fn invalid_missing_and_retired_proofs_deny_before_any_claim_or_budget() -> AnchoredTestResult {
    use chio_kernel::dpop::DpopError;
    for (invalid, expected) in [
        ("missing", DpopError::MissingProof),
        ("signature", DpopError::Signature),
        ("domain", DpopError::AuthorityMismatch),
        ("expired", DpopError::Expired),
        ("retired", DpopError::Schema),
    ] {
        let route = Route::new()?;
        let mut request = route.request(invalid, &[1])?;
        let mut proof = request.dpop_proof.take().ok_or("proof absent")?;
        match invalid {
            "missing" => {}
            "signature" => {
                proof.body.nonce.push_str("-unsigned");
                request.dpop_proof = Some(proof);
            }
            "retired" => {
                // Keep the malformed schema genuinely signed under the Subject wrapper.
                proof.body.schema = "chio.dpop_proof.v2".into();
                let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(route.agent.clone()));
                let (signed, _) = chio_core::crypto::sign_wrapped_for_identity(
                    &signer,
                    &route.agent.public_key(),
                    DPOP_SCHEMA,
                    &proof.body,
                )?;
                proof.signature = signed.signature;
                request.dpop_proof = Some(proof);
            }
            _ => {
                if invalid == "domain" {
                    proof.body.replay_authority.max_clock_skew_secs = 29;
                } else {
                    proof.body.issued_at = now_ms() / 1000 - 62;
                }
                request.dpop_proof = Some(sign_dpop_proof(
                    proof.body,
                    &RoleSigner::new(AuthorityRole::Subject, Arc::new(route.agent.clone())),
                )?);
            }
        }
        let response = route.kernel.evaluate_tool_call_blocking(&request)?;
        assert_eq!(response.verdict, Verdict::Deny, "{invalid}");
        assert_eq!(response.reason, Some(expected.to_string()), "{invalid}");
        assert_eq!(
            response
                .receipt
                .metadata
                .as_ref()
                .and_then(|value| value.pointer("/chio_kernel/rejection_code"))
                .and_then(serde_json::Value::as_str),
            Some(expected.code()),
            "{invalid}"
        );
        assert!(response.output.is_none(), "{invalid}");
        assert_eq!(route.counts()?, (0, 0), "{invalid}");
        assert_eq!(route.calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn missing_and_null_authority_proofs_refuse_decoding_before_any_claim_or_budget(
) -> AnchoredTestResult {
    for (authority, expected) in [
        (None, "missing field `replay_authority`"),
        (
            Some(serde_json::Value::Null),
            "invalid type: null, expected a JSON object",
        ),
    ] {
        let route = Route::new()?;
        let request = route.request("authority-free-proof", &[1])?;
        let mut proof = serde_json::to_value(request.dpop_proof.ok_or("proof absent")?)?;
        let body = proof["body"].as_object_mut().ok_or("proof body absent")?;
        match authority {
            None => {
                body.remove("replay_authority");
            }
            Some(value) => {
                body.insert("replay_authority".into(), value);
            }
        }
        let error = serde_json::from_value::<DpopProof>(proof)
            .expect_err("authority-free proof must fail decoding");
        assert_eq!(error.to_string(), expected);
        assert_eq!(route.counts()?, (0, 0));
        assert_eq!(route.calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}
