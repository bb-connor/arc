//! Public caller routes use exact original custody across namespace collisions
//! and approval waits, with the same library identity as physical SQLite.
use super::*;
use chio_core::capability::attenuation::scope_hash;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedApprovalTokenBody,
    GovernedTransactionIntent, ThresholdApprovalProposal,
};
use chio_core::capability::threshold_approval::ThresholdApprovalRequirement;
use chio_core::crypto::{AuthorityRole, RoleKeyResolver, RoleSigner};
use chio_core::receipt::body::ChioReceipt;
use chio_kernel::admission_operation::AdmissionIdentifier;
use chio_kernel::caller_delivery::{CallerExecutorIdentityV1, CallerInvocationBindingV1};
use chio_kernel::{
    AuthorityProfile, CallerExecutionReport, CallerStartResponse, KernelAuthorities,
    KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_security_types::clock::{Clock, ClockError, ClockReading, MonotonicInstant, UnixMillis};
use chio_store_sqlite::caller_execution_ledger::SqliteCallerExecutionLedger;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct MovingClock {
    epoch_ms: u64,
    now_ms: AtomicU64,
}
impl Clock for MovingClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let now = self.now_ms.load(Ordering::SeqCst);
        Ok(ClockReading::new(
            UnixMillis::new(now),
            MonotonicInstant::from_nanos((now - self.epoch_ms) * 1_000_000),
        ))
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    clock: Arc<MovingClock>,
    kernel: ChioKernel,
    authority: SqliteAuthorityStore,
    executor: CallerExecutorIdentityV1,
    executor_signer: RoleSigner,
    original: KernelAuthoritySnapshot,
}
impl Fixture {
    fn new(grant_scope: &ChioScope) -> TestResult<Self> {
        let directory = chio_test_support::private_tempdir()?;
        let locks = directory.path().join("locks");
        create_private_directory(&locks)?;
        let database = directory.path().join("authority.db");
        SqliteAuthorityStore::provision(&database, &locks)?;
        let epoch_ms = now_unix_ms()? / 1000 * 1000;
        let clock = Arc::new(MovingClock {
            epoch_ms,
            now_ms: AtomicU64::new(epoch_ms),
        });
        let authority =
            SqliteAuthorityStore::open_serving_with_clock(&database, &locks, clock.clone())?;
        let slot = |role| RoleSigner::new(role, Arc::new(Keypair::generate()));
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: slot(AuthorityRole::Receipt),
                dispatch: slot(AuthorityRole::Dispatch),
                capability: slot(AuthorityRole::Capability),
                checkpoint: Some(slot(AuthorityRole::Checkpoint)),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )?;
        let issuer = authorities
            .key_id(AuthorityRole::Capability)
            .ok_or("configured capability slot")?;
        let mut config = crate::caller_kernel_config(Arc::new(authorities));
        config
            .capability_trust_roots
            .insert(issuer, scope_hash(grant_scope)?);
        // Freeze the ledger's pins from the same installation as the kernel.
        let original = KernelAuthoritySnapshot::new_with_roots(
            Arc::clone(&config.authorities),
            &config.verify_only_keys,
            &config.capability_issuers,
            &config.capability_trust_roots,
        )?;
        let origins = RetainedTestOrigins::new();
        let mut kernel = ChioKernel::new_with_clock(config, clock.clone())?;
        kernel.set_durable_admission_store(
            Arc::new(authority.admission_operation_store()),
            Arc::new(authority.tool_outcome_store()),
            authority.mutation_fence(),
            origins.clone(),
            origins.clone(),
        )?;
        kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
        kernel.register_tool_server(Box::new(MutationServer {
            invocations: Arc::new(AtomicU64::new(0)),
        }));
        let executor_key = Keypair::generate();
        let executor = CallerExecutorIdentityV1 {
            executor_id: AdmissionIdentifier::try_new("executor_id", "review-caller")?,
            public_key: executor_key.public_key(),
            key_epoch: 1,
        };
        kernel.set_caller_executor(executor.clone())?;
        Ok(Self {
            directory,
            clock,
            kernel,
            authority,
            executor,
            executor_signer: RoleSigner::new(AuthorityRole::Subject, Arc::new(executor_key)),
            original,
        })
    }
    fn assert_original_receipt(&self, receipt: &ChioReceipt) -> TestResult {
        let id = self
            .original
            .authorities()
            .key_id(AuthorityRole::Receipt)
            .ok_or("original receipt slot")?;
        let key = self
            .original
            .resolve(AuthorityRole::Receipt, &id)
            .ok_or("original receipt key")?;
        assert_eq!(key.id(), id);
        assert_eq!(receipt.signer, id);
        assert!(receipt.verify_signature(&key)?);
        Ok(())
    }
    fn strict_nonces(&mut self) {
        let config = chio_kernel::execution_nonce::ExecutionNonceConfig {
            nonce_ttl_secs: 30,
            nonce_store_capacity: 16,
            require_nonce: true,
        };
        self.kernel.set_execution_nonce_store(
            config.clone(),
            Box::new(
                chio_kernel::execution_nonce::InMemoryExecutionNonceStore::from_config(&config),
            ),
        );
    }
    fn finish(
        &self,
        authorization: &chio_kernel::caller_delivery::SignedCallerDispatchAuthorizationV1,
        expected: &CallerInvocationBindingV1,
    ) -> TestResult<ToolCallResponse> {
        let ledger = SqliteCallerExecutionLedger::provision_with_clock(
            &self.directory.path().join("executor.db"),
            self.executor.clone(),
            4,
            self.clock.clone(),
        )?;
        let report = ledger.execute_once(
            authorization,
            &self.original,
            expected,
            &self.executor_signer,
            || {
                Ok(CallerExecutionReport {
                    output: serde_json::json!({"external": true}),
                    realized_cost: None,
                })
            },
        )?;
        Ok(self
            .kernel
            .reconcile_authenticated_caller_execution_blocking(authorization, &report)?)
    }
}

#[cfg(unix)]
#[test]
fn caller_start_and_report_select_original_operation_across_tenants() -> TestResult {
    use chio_core::session::{
        EnterpriseFederationMethod, EnterpriseIdentityContext, OAuthBearerFederatedClaims,
        OAuthBearerSessionAuthInput, OperationContext, RequestId, SessionAuthContext,
        SessionOperation, ToolCallOperation,
    };
    let mut grant_scope = scope();
    grant_scope.grants[0].max_invocations = Some(4);
    let mut fixture = Fixture::new(&grant_scope)?;
    let agent = Keypair::generate();
    let capability = fixture
        .kernel
        .issue_capability(&agent.public_key(), grant_scope, 300)?;
    let mut request = request(&capability);
    request.request_id = "reused-caller-request".into();
    let session = fixture
        .kernel
        .open_session(agent.public_key().id().to_hex(), vec![capability.clone()])?;
    fixture.kernel.set_session_auth_context(
        &session,
        SessionAuthContext::streamable_http_oauth_bearer_with_claims(OAuthBearerSessionAuthInput {
            principal: Some("oidc:https://issuer.example#sub:tenant-b".into()),
            issuer: Some("https://issuer.example".into()),
            subject: Some("tenant-b".into()),
            audience: Some("chio-mcp".into()),
            scopes: vec!["mcp:invoke".into()],
            federated_claims: OAuthBearerFederatedClaims::default(),
            enterprise_identity: Some(EnterpriseIdentityContext {
                provider_id: "review-tenant-provider".into(),
                provider_record_id: None,
                provider_kind: "oidc_jwks".into(),
                federation_method: EnterpriseFederationMethod::Jwt,
                principal: "oidc:https://issuer.example#sub:tenant-b".into(),
                subject_key: "tenant-b-subject".into(),
                client_id: None,
                object_id: None,
                tenant_id: Some("caller-tenant-b".into()),
                organization_id: None,
                groups: vec![],
                roles: vec![],
                source_subject: None,
                attribute_sources: Default::default(),
                trust_material_ref: None,
            }),
            token_fingerprint: Some("review-tenant-b".into()),
            origin: None,
        }),
    )?;
    fixture.kernel.activate_session(&session)?;
    let context = OperationContext::new(
        session,
        RequestId::new(&request.request_id),
        agent.public_key().id().to_hex(),
    );
    let operation = SessionOperation::ToolCall(Box::new(ToolCallOperation {
        capability,
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        arguments: request.arguments.clone(),
        dpop_proof: None,
        execution_nonce: None,
        governed_intent: None,
        approval_token: None,
        approval_tokens: vec![],
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        model_metadata: None,
        extra_metadata: None,
    }));
    let response = fixture
        .kernel
        .evaluate_session_operation(&context, &operation)?;
    let chio_kernel::SessionOperationResponse::ToolCall(tenant_response) = response else {
        return Err("tenant operation omitted its tool response".into());
    };
    assert_eq!(
        tenant_response.verdict,
        Verdict::Allow,
        "{:?}",
        tenant_response.reason
    );
    assert_eq!(
        tenant_response.receipt.tenant_id.as_deref(),
        Some("caller-tenant-b")
    );
    fixture.strict_nonces();
    let reserved = fixture.kernel.reserve_caller_execution_blocking(&request)?;
    assert_eq!(reserved.verdict, Verdict::Allow, "{:?}", reserved.reason);
    let nonce = reserved.execution_nonce.ok_or("original caller nonce")?;
    let expected = crate::reserved_caller_invocation(
        &fixture.authority,
        &request,
        &nonce,
        fixture.clock.now_ms.load(Ordering::SeqCst),
    )?;
    let authorization = match fixture
        .kernel
        .start_caller_execution_blocking(&nonce, &request.arguments)?
    {
        CallerStartResponse::Authorized(value) => *value,
        CallerStartResponse::Denied(response) => {
            return Err(format!("{:?}", response.reason).into())
        }
    };
    let completed = fixture.finish(&authorization, &expected)?;
    assert_eq!(completed.verdict, Verdict::Allow, "{:?}", completed.reason);
    fixture.assert_original_receipt(&completed.receipt)?;
    assert_eq!(
        fixture
            .authority
            .admission_operation_store()
            .load_by_operation_id(&expected.operation_id)?
            .ok_or("original caller")?
            .state(),
        AdmissionOperationState::Completed
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn reserve_for_caller_nonce_refusal_replays_one_canonical_compensation() -> TestResult {
    let grant_scope = scope();
    let mut fixture = Fixture::new(&grant_scope)?;
    fixture.strict_nonces();
    let invocations = Arc::new(AtomicU64::new(0));
    fixture
        .kernel
        .register_tool_server(Box::new(MutationServer {
            invocations: invocations.clone(),
        }));
    let agent = Keypair::generate();
    let capability = fixture
        .kernel
        .issue_capability(&agent.public_key(), grant_scope, 300)?;
    let mut request = request(&capability);
    request.request_id = "reserve-for-caller-terminal-refusal".into();
    let initial = fixture
        .kernel
        .authorize_tool_call_reserving_blocking_with_metadata(&request, None)?;
    assert_eq!(initial.verdict, Verdict::Deny);
    assert_eq!(
        initial.reason.as_deref(),
        Some("durable execution nonces do not support reserve-for-caller authorization")
    );
    assert!(initial.output.is_none());
    assert!(initial.execution_nonce.is_none());
    fixture.assert_original_receipt(&initial.receipt)?;
    let metadata: AdmissionReceiptMetadataV1 = serde_json::from_value(
        initial
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get(ADMISSION_RECEIPT_METADATA_KEY))
            .cloned()
            .ok_or("canonical compensation metadata")?,
    )?;
    let store = fixture.authority.admission_operation_store();
    let terminal = store
        .load_by_operation_id(&metadata.operation_id)?
        .ok_or("compensated operation")?;
    assert_eq!(
        terminal.state(),
        AdmissionOperationState::CompensatedBeforeDispatch
    );
    assert!(terminal.dispatch_commit().is_none());
    let canonical = canonical_json_bytes(&initial.receipt)?;
    assert_eq!(
        canonical_json_bytes(
            &store
                .load_chio_receipt(&initial.receipt.id)?
                .ok_or("stored refusal")?
        )?,
        canonical
    );
    assert_eq!(fixture.kernel.receipt_log().len(), 1);
    for _ in 0..2 {
        let replay = fixture
            .kernel
            .authorize_tool_call_reserving_blocking_with_metadata(&request, None)?;
        assert_eq!(replay.verdict, initial.verdict);
        assert_eq!(replay.reason, initial.reason);
        assert_eq!(replay.output, initial.output);
        assert_eq!(replay.terminal_state, initial.terminal_state);
        assert!(replay.execution_nonce.is_none());
        assert_eq!(canonical_json_bytes(&replay.receipt)?, canonical);
        assert_eq!(
            store.load_by_operation_id(&metadata.operation_id)?,
            Some(terminal.clone())
        );
        assert_eq!(fixture.kernel.receipt_log().len(), 1);
    }
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    Ok(())
}

struct Requirement(ThresholdApprovalRequirement);

impl chio_kernel::threshold_approval::ThresholdApprovalRequirementResolver for Requirement {
    fn resolve_requirement(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<ThresholdApprovalRequirement>, String> {
        Ok(Some(self.0.clone()))
    }
}

#[cfg(unix)]
#[test]
fn caller_approval_wait_past_nonce_ttl_keeps_only_original_bound_authority() -> TestResult {
    let mut grant_scope = scope();
    grant_scope.grants[0].max_invocations = Some(4);
    grant_scope.grants[0]
        .constraints
        .push(Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: 100,
                currency: "USD".into(),
            },
            approval_budget_id: "bound-nonce-budget".into(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: None,
        });
    let mut fixture = Fixture::new(&grant_scope)?;
    fixture.strict_nonces();
    let approver = Keypair::generate();
    fixture
        .kernel
        .set_threshold_approval_requirement_resolver(Arc::new(Requirement(
            ThresholdApprovalRequirement::new(
                fixture.kernel.policy_hash().into(),
                1,
                vec![
                    chio_core::capability::threshold_approval::ThresholdApproverIdentity {
                        identifier: "original-reviewer".into(),
                        public_key: approver.public_key(),
                    },
                ],
                "original-directory".into(),
                120,
            )?,
        )));
    let subject = Keypair::generate().public_key();
    let capability = fixture
        .kernel
        .issue_capability(&subject, grant_scope, 300)?;
    assert_eq!(capability.subject, subject.id());
    let mut request = request(&capability);
    request.request_id = "approval-after-nonce-ttl".into();
    let mut intent = GovernedTransactionIntent {
        id: "bound-nonce-intent".into(),
        server_id: request.server_id.clone(),
        tool_name: request.tool_name.clone(),
        purpose: "wait for original approval".into(),
        max_amount: Some(MonetaryAmount {
            units: 100,
            currency: "USD".into(),
        }),
        commerce: None,
        metered_billing: None,
        runtime_attestation: None,
        call_chain: None,
        autonomy: None,
        context: None,
        body: Default::default(),
    };
    chio_kernel::approval::ToolApprovalContext::bind(
        &mut intent,
        &capability,
        &request.arguments,
        &request.request_id,
        fixture.kernel.policy_hash(),
        "original-approval-context",
    )?;
    request.governed_intent = Some(intent);
    let pending = fixture.kernel.reserve_caller_execution_blocking(&request)?;
    assert_eq!(
        pending.verdict,
        Verdict::PendingApproval,
        "{:?}",
        pending.reason
    );
    let store = fixture.authority.admission_operation_store();
    let original = store
        .load_unambiguous_retained_tool_request(
            &AdmissionIdentifier::try_new("request_id", &request.request_id)?,
            &fixture.authority.mutation_fence(),
            fixture.clock.epoch_ms,
        )?
        .ok_or("pending original")?
        .0;
    let issued = store
        .load_execution_nonce_issuance(
            original.binding().operation_id(),
            &fixture.authority.mutation_fence(),
            fixture.clock.epoch_ms,
        )?
        .ok_or("original nonce issuance")?;
    request.execution_nonce = Some(issued.signed_nonce().clone());
    let Some(chio_kernel::ToolCallOutput::Value(value)) = pending.output else {
        return Err("approval proposal".into());
    };
    let proposal: ThresholdApprovalProposal = serde_json::from_value(value)?;
    request.approval_tokens = vec![GovernedApprovalToken::sign(
        GovernedApprovalTokenBody {
            id: "original-approved-vote".into(),
            approver: approver.public_key().id(),
            subject: subject.id(),
            governed_intent_hash: proposal.body.governed_intent_hash.clone(),
            request_id: request.request_id.clone(),
            threshold_proposal_hash: Some(proposal.artifact_digest()?),
            issued_at: proposal.body.proposal_created_at,
            expires_at: proposal.body.proposal_deadline,
            decision: GovernedApprovalDecision::Approved,
        },
        &RoleSigner::new(AuthorityRole::Subject, Arc::new(approver)),
    )?];
    request.threshold_approval_proposal = Some(proposal);
    fixture
        .clock
        .now_ms
        .store(fixture.clock.epoch_ms + 31_000, Ordering::SeqCst);
    let reserved = fixture.kernel.reserve_caller_execution_blocking(&request)?;
    assert_eq!(reserved.verdict, Verdict::Allow, "{:?}", reserved.reason);
    let nonce = request
        .execution_nonce
        .as_ref()
        .ok_or("presented original")?;
    let expected = crate::reserved_caller_invocation(
        &fixture.authority,
        &request,
        nonce,
        fixture.clock.now_ms.load(Ordering::SeqCst),
    )?;
    assert_eq!(&expected.operation_id, original.binding().operation_id());
    let authorization = match fixture
        .kernel
        .start_caller_execution_with_credentials_blocking(
            nonce,
            &request.arguments,
            chio_kernel::CallerStartCredentials {
                approval_tokens: request.approval_tokens.clone(),
                threshold_approval_proposal: request.threshold_approval_proposal.clone(),
                ..Default::default()
            },
        )? {
        CallerStartResponse::Authorized(value) => *value,
        CallerStartResponse::Denied(response) => {
            return Err(format!("{:?}", response.reason).into())
        }
    };
    assert!(authorization.authorization.expires_at_unix_ms > fixture.clock.epoch_ms + 31_000);
    assert!(authorization.authorization.expires_at_unix_ms <= fixture.clock.epoch_ms + 120_000);
    assert_eq!(
        fixture.finish(&authorization, &expected)?.verdict,
        Verdict::Allow
    );
    Ok(())
}
