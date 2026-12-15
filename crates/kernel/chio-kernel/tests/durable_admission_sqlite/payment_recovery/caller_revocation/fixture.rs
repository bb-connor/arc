use super::*;
use chio_core::capability::attenuation::{
    compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationParent,
};
use chio_core::capability::token::CapabilityTokenAttenuationBody;
use chio_core::capability::token::CapabilityTokenBody;
use chio_core_types::crypto::{AuthorityRole, KeySet, PublicKey, RoleSigner, Signer};
use chio_kernel::caller_delivery::CallerInvocationBindingV1;
use chio_kernel::revocation_store::RevocationStoreError;
use chio_kernel::RevocationStore;
use chio_kernel::{
    AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot,
};
use chio_store_sqlite::caller_execution_ledger::SqliteCallerExecutionLedger;
use chio_store_sqlite::{SqliteAdmissionOperationStore, SqliteReceiptStore};

#[derive(Clone, Copy)]
pub(super) enum ClockFault {
    Unavailable,
    Regress,
}

pub(super) struct SharedClock {
    epoch_ms: u64,
    current_ms: AtomicU64,
    kernel_fault: AtomicU8,
    triggered: AtomicU8,
}

struct ClockPort {
    source: Arc<SharedClock>,
    kernel: bool,
}

impl Clock for ClockPort {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let fault = if self.kernel {
            self.source.kernel_fault.swap(0, Ordering::SeqCst)
        } else {
            0
        };
        if fault != 0 {
            self.source.triggered.store(fault, Ordering::SeqCst);
        }
        if fault == 1 {
            return Err(ClockError::Unavailable);
        }
        let now = self.source.now();
        let monotonic = now
            .checked_sub(self.source.epoch_ms)
            .and_then(|elapsed| elapsed.checked_mul(1_000_000))
            .ok_or(ClockError::Overflow)?;
        let emitted = if fault == 2 {
            now.checked_sub(1).ok_or(ClockError::BeforeEpoch)?
        } else {
            now
        };
        Ok(ClockReading::new(
            UnixMillis::new(emitted),
            MonotonicInstant::from_nanos(monotonic),
        ))
    }
}

impl SharedClock {
    pub(super) fn now(&self) -> u64 {
        self.current_ms.load(Ordering::SeqCst)
    }

    fn port(self: &Arc<Self>, kernel: bool) -> Arc<dyn Clock> {
        Arc::new(ClockPort {
            source: self.clone(),
            kernel,
        })
    }

    pub(super) fn fail_next_kernel_read(&self, fault: ClockFault) {
        self.triggered.store(0, Ordering::SeqCst);
        self.kernel_fault.store(
            match fault {
                ClockFault::Unavailable => 1,
                ClockFault::Regress => 2,
            },
            Ordering::SeqCst,
        );
    }

    pub(super) fn assert_triggered(&self, fault: ClockFault) {
        assert_eq!(
            self.triggered.load(Ordering::SeqCst),
            match fault {
                ClockFault::Unavailable => 1,
                ClockFault::Regress => 2,
            }
        );
    }

    fn elapse_recovery_lease(&self) -> TestResult {
        self.current_ms
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                now.checked_add(60_001)
            })
            .map_err(|_| "shared trusted clock overflow")?;
        Ok(())
    }
}

struct PreparedCaller {
    request: ToolCallRequest,
    authorization: SignedCallerDispatchAuthorizationV1,
    invocation: CallerInvocationBindingV1,
    revocation_id: Option<String>,
    effects: Arc<AtomicU64>,
}

pub(super) struct RecordedCaller {
    pub(super) request: ToolCallRequest,
    pub(super) authorization: SignedCallerDispatchAuthorizationV1,
    pub(super) invocation: CallerInvocationBindingV1,
    pub(super) report: SignedCallerDeliveryReportV1,
    pub(super) revocation_id: Option<String>,
    pub(super) original_operation: AdmissionOperationV1,
    pub(super) original_blob: CanonicalInvocationBlobV1,
    pub(super) effects: Arc<AtomicU64>,
}

impl RecordedCaller {
    pub(super) fn id(&self) -> &AdmissionOperationId {
        &self.authorization.authorization.invocation.operation_id
    }
}

pub(super) struct PendingCallers {
    pub(super) kernel: ChioKernel,
    pub(super) operations: Arc<SqliteAdmissionOperationStore>,
    pub(super) authority: SqliteAuthorityStore,
    pub(super) fence: StoreMutationFence,
    pub(super) callers: [RecordedCaller; 2],
    pub(super) clock: Arc<SharedClock>,
    pub(super) remote_invocations: Arc<AtomicU64>,
    ledger: SqliteCallerExecutionLedger,
    pub(super) roles: CallerRoles,
    pub(super) origins: Arc<RetainedTestOrigins>,
    _directory: tempfile::TempDir,
}

#[derive(Debug, PartialEq)]
pub(super) struct Snapshot {
    pub(super) operation: AdmissionOperationV1,
    pub(super) raw_digest: String,
    pub(super) outcome: ToolOutcomeRecordV1,
    pub(super) evaluation: Option<PostReturnEvaluationRecordV1>,
    pub(super) status: Option<AdmissionRecoveryStatusV1>,
    pub(super) usage: Option<chio_kernel::budget_store::BudgetUsageRecord>,
    pub(super) effects: u64,
}

// The fixture owns a fixed installation across both kernels. No signed
// message or reopened kernel selects the keys used for retained reports.
pub(super) struct CallerRoles {
    pub(super) snapshot: KernelAuthoritySnapshot,
    pub(super) receipt: PublicKey,
    pub(super) executor: CallerExecutorIdentityV1,
    executor_signer: RoleSigner,
    root_scope: ChioScope,
}

fn delegation_scope() -> TestResult<ChioScope> {
    let mut parent = scope();
    parent
        .grants
        .first_mut()
        .ok_or("original parent grant")?
        .operations
        .push(Operation::Delegate);
    Ok(parent)
}

impl CallerRoles {
    fn narrowed_body(
        &self,
        body: CapabilityTokenBody,
    ) -> TestResult<CapabilityTokenAttenuationBody> {
        let proof = AttenuationProof {
            parent_scope_hash: self
                .snapshot
                .trusted_scope_hash(&body.issuer)
                .ok_or("original delegation root")?,
            child_scope_hash: scope_hash(&body.scope)?,
            normalized_subset_proof: compute_attenuation_witness(&self.root_scope, &body.scope)?,
        };
        Ok(CapabilityTokenAttenuationBody {
            body,
            caveats: vec![],
            scope_attenuations: vec![],
            attenuation_proof: proof,
            budget_share_bps: None,
        })
    }
}

fn caller_configs(mode: RevocationMode) -> TestResult<(CallerRoles, KernelConfig, KernelConfig)> {
    let receipt = Keypair::generate();
    let receipt_pin = receipt.public_key();
    let capability = Keypair::generate();
    let issuer = capability.public_key();
    let authorities = Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt)),
            dispatch: RoleSigner::new(AuthorityRole::Dispatch, Arc::new(Keypair::generate())),
            capability: RoleSigner::new(AuthorityRole::Capability, Arc::new(capability)),
            checkpoint: Some(RoleSigner::new(
                AuthorityRole::Checkpoint,
                Arc::new(Keypair::generate()),
            )),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?);
    let mut config = crate::caller_kernel_config(authorities.clone());
    let root_scope = if matches!(mode, RevocationMode::Ancestor) {
        delegation_scope()?
    } else {
        scope()
    };
    config
        .capability_trust_roots
        .insert(issuer.id(), scope_hash(&root_scope)?);
    let mut reopened = crate::caller_kernel_config(authorities);
    reopened
        .capability_trust_roots
        .clone_from(&config.capability_trust_roots);
    let snapshot = KernelAuthoritySnapshot::new_with_roots(
        config.authorities.clone(),
        &config.verify_only_keys,
        &config.capability_issuers,
        &config.capability_trust_roots,
    )?;
    let executor_key = Keypair::generate();
    let executor = CallerExecutorIdentityV1 {
        executor_id: AdmissionIdentifier::try_new("executor_id", "caller-recovery-executor")?,
        public_key: executor_key.public_key(),
        key_epoch: 1,
    };
    assert_ne!(executor.public_key.id(), snapshot.dispatch_id());
    let roles = CallerRoles {
        snapshot,
        root_scope,
        receipt: receipt_pin,
        executor,
        executor_signer: RoleSigner::new(AuthorityRole::Subject, Arc::new(executor_key)),
    };
    Ok((roles, config, reopened))
}

fn configure(
    authority: &SqliteAuthorityStore,
    clock: &Arc<SharedClock>,
    config: KernelConfig,
    receipt_path: &std::path::Path,
    executor: &CallerExecutorIdentityV1,
    remote_invocations: &Arc<AtomicU64>,
    receipt: &PublicKey,
    origins: &Arc<RetainedTestOrigins>,
) -> TestResult<ChioKernel> {
    let receipt_store = crate::pin_kernel_checkpoints(
        SqliteReceiptStore::open_with_clock(
            receipt_path,
            clock.port(false),
            receipt_trust(receipt.clone())?,
        )?,
        &config.authorities,
    )?;
    let mut kernel = ChioKernel::new_with_clock(config, clock.port(true))?;
    kernel.set_receipt_store_handle(Arc::new(receipt_store))?;
    kernel.set_durable_admission_store(
        Arc::new(authority.admission_operation_store()),
        Arc::new(authority.tool_outcome_store()),
        authority.mutation_fence(),
        origins.clone(),
        origins.clone(),
    )?;
    kernel.set_budget_store_handle(Arc::new(authority.budget_store()));
    kernel.set_revocation_store_handle(Arc::new(authority.revocation_store()));
    kernel.set_caller_executor(executor.clone())?;
    let nonce_config = chio_kernel::execution_nonce::ExecutionNonceConfig {
        nonce_ttl_secs: 30,
        nonce_store_capacity: 16,
        require_nonce: true,
    };
    kernel.set_execution_nonce_store(
        nonce_config.clone(),
        Box::new(
            chio_kernel::execution_nonce::InMemoryExecutionNonceStore::from_config(&nonce_config),
        ),
    );
    kernel.register_tool_server(Box::new(MutationServer {
        invocations: remote_invocations.clone(),
    }));
    Ok(kernel)
}

fn prepare_caller(
    kernel: &ChioKernel,
    roles: &CallerRoles,
    authority: &SqliteAuthorityStore,
    mode: RevocationMode,
    label: &str,
    now: u64,
) -> TestResult<PreparedCaller> {
    let subject = Keypair::generate();
    let (capability, revocation_id) = if matches!(mode, RevocationMode::Ancestor) {
        let parent_subject = Arc::new(Keypair::generate());
        let signer = roles.snapshot.authorities().capability();
        let issuer = signer.public_key()?;
        let root = roles
            .snapshot
            .trusted_scope_hash(&issuer.id())
            .ok_or("original delegation root")?;
        let parent =
            kernel.issue_capability(&parent_subject.public_key(), roles.root_scope.clone(), 300)?;
        kernel.register_delegation_parent(&parent)?;
        let child_scope = scope();
        let link = delegate(
            DelegationParent {
                token: &parent,
                issuer_key: &issuer,
                trusted_scope_hash: &root,
            },
            &child_scope,
            &RoleSigner::new(AuthorityRole::Subject, parent_subject.clone()),
            &subject.public_key(),
            chio_core_types::ScopeAttenuation::empty(),
            now / 1_000,
            [21; 16],
        )?;
        let capability = CapabilityToken::sign_attenuated_with_keys(
            roles.narrowed_body(CapabilityTokenBody {
                id: format!("caller-recovery-child-{label}"),
                issuer: issuer.id(),
                subject: subject.public_key().id(),
                scope: child_scope,
                issued_at: now / 1_000,
                expires_at: parent.expires_at,
                delegation_chain: link.complete_chain(),
                aggregate_invocation_budget: None,
            })?,
            KeySet::from_untrusted_keys([parent_subject.public_key()])?,
            signer,
        )?;
        assert!(capability.verify_signature(&issuer)?);
        assert_eq!(capability.delegation_chain.len(), 1);
        assert_eq!(
            capability
                .delegation_chain
                .first()
                .ok_or("signed ancestor")?
                .capability_id,
            parent.id
        );
        (capability, Some(parent.id))
    } else {
        let capability = kernel.issue_capability(&subject.public_key(), scope(), 300)?;
        let revoked = matches!(mode, RevocationMode::Leaf).then(|| capability.id.clone());
        (capability, revoked)
    };
    let mut original = request(&capability);
    original.request_id = format!("caller-recovery-{label}");
    let reserved = kernel.reserve_caller_execution_blocking(&original)?;
    assert_eq!(reserved.verdict, Verdict::Allow);
    assert!(reserved.receipt.verify_signature(&roles.receipt)?);
    let nonce = reserved
        .execution_nonce
        .ok_or("original kernel reservation nonce")?;
    let invocation = crate::reserved_caller_invocation(authority, &original, &nonce, now)?;
    let authorization = match kernel.start_caller_execution_blocking(&nonce, &original.arguments)? {
        CallerStartResponse::Authorized(authorization) => *authorization,
        CallerStartResponse::Denied(_) => {
            return Err("original supported caller start denied".into())
        }
    };
    authorization.verify_for_claim(&roles.snapshot, &roles.executor, &invocation, now)?;
    Ok(PreparedCaller {
        request: original,
        invocation,
        authorization,
        revocation_id,
        effects: Arc::new(AtomicU64::new(0)),
    })
}

fn record_caller(
    kernel: &mut ChioKernel,
    authority: &SqliteAuthorityStore,
    clock: &Arc<SharedClock>,
    roles: &CallerRoles,
    ledger: &SqliteCallerExecutionLedger,
    prepared: PreparedCaller,
    revoke: bool,
) -> TestResult<RecordedCaller> {
    let effects = prepared.effects.clone();
    let report = ledger.execute_once(
        &prepared.authorization,
        &roles.snapshot,
        &prepared.invocation,
        &roles.executor_signer,
        || {
            effects.fetch_add(1, Ordering::SeqCst);
            Ok(CallerExecutionReport {
                output: serde_json::json!({"original_caller_effect": true}),
                realized_cost: None,
            })
        },
    )?;
    let reached = Arc::new(AtomicU64::new(0));
    let revocation_result = Arc::new(Mutex::new(None::<Result<bool, RevocationStoreError>>));
    let native_revocations = Arc::new(authority.revocation_store());
    let revoke_id = revoke.then(|| prepared.revocation_id.clone()).flatten();
    let observed_id = revoke_id.clone();
    let callback_count = reached.clone();
    let callback_result = revocation_result.clone();
    let callback_clock = clock.clone();
    kernel.install_durable_finalization_cutpoint(Arc::new(move |cutpoint| {
        if cutpoint == DurableFinalizationCutpoint::ToolReturnRecorded {
            callback_count.fetch_add(1, Ordering::SeqCst);
            if let Some(id) = revoke_id.as_ref() {
                let result = native_revocations.revoke(id);
                if let Ok(mut slot) = callback_result.lock() {
                    *slot = Some(result);
                }
            } else {
                callback_clock.fail_next_kernel_read(ClockFault::Unavailable);
            }
        }
    }));
    let error = kernel
        .reconcile_authenticated_caller_execution_blocking(&prepared.authorization, &report)
        .err()
        .ok_or("original report must stop after authenticated return capture")?;
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    if let Some(id) = observed_id.as_ref() {
        assert!(revocation_result
            .lock()
            .map_err(|_| "revocation result lock")?
            .take()
            .ok_or("native revocation callback result")??);
        assert!(authority.revocation_store().is_revoked(id)?);
        require_revocation(
            &error,
            if prepared.request.capability.delegation_chain.is_empty() {
                RevocationMode::Leaf
            } else {
                RevocationMode::Ancestor
            },
            id,
        )?;
    } else {
        clock.assert_triggered(ClockFault::Unavailable);
        require_clock(&error, ClockError::Unavailable)?;
    }
    let operations = authority.admission_operation_store();
    let id = &prepared.authorization.authorization.invocation.operation_id;
    let original_operation = operations
        .load_by_operation_id(id)?
        .ok_or("captured caller operation")?;
    assert_eq!(
        original_operation.state(),
        AdmissionOperationState::Finalizing
    );
    let original_blob = authority
        .tool_outcome_store()
        .load_raw_invocation_by_operation(id)?
        .ok_or("authentic retained caller return")?
        .canonical_blob()?;
    Ok(RecordedCaller {
        request: prepared.request,
        invocation: prepared.invocation,
        authorization: prepared.authorization,
        report,
        revocation_id: observed_id,
        original_operation,
        original_blob,
        effects: prepared.effects,
    })
}

impl PendingCallers {
    pub(super) fn new(mode: RevocationMode) -> TestResult<Self> {
        let directory = chio_test_support::private_tempdir()?;
        let database = directory.path().join("authority.db");
        let locks = directory.path().join("locks");
        let receipts = directory.path().join("receipts.db");
        create_private_directory(&locks)?;
        SqliteAuthorityStore::provision(&database, &locks)?;
        let epoch_ms = now_unix_ms()? / 1_000 * 1_000;
        let clock = Arc::new(SharedClock {
            epoch_ms,
            current_ms: AtomicU64::new(epoch_ms),
            kernel_fault: AtomicU8::new(0),
            triggered: AtomicU8::new(0),
        });
        let (roles, config, reopened) = caller_configs(mode)?;
        let ledger = SqliteCallerExecutionLedger::provision_with_clock(
            &directory.path().join("executor.db"),
            roles.executor.clone(),
            4,
            clock.port(false),
        )?;
        let remote_invocations = Arc::new(AtomicU64::new(0));
        let origins = RetainedTestOrigins::new();
        let (callers, old_fence) = {
            let authority = SqliteAuthorityStore::open_serving_with_clock(
                &database,
                &locks,
                clock.port(false),
            )?;
            let mut kernel = configure(
                &authority,
                &clock,
                config,
                &receipts,
                &roles.executor,
                &remote_invocations,
                &roles.receipt,
                &origins,
            )?;
            let first = prepare_caller(&kernel, &roles, &authority, mode, "a", clock.now())?;
            let second = prepare_caller(&kernel, &roles, &authority, mode, "b", clock.now())?;
            let (first, second) = if first.authorization.authorization.invocation.operation_id
                < second.authorization.authorization.invocation.operation_id
            {
                (first, second)
            } else {
                (second, first)
            };
            let first = record_caller(
                &mut kernel,
                &authority,
                &clock,
                &roles,
                &ledger,
                first,
                true,
            )?;
            let second = record_caller(
                &mut kernel,
                &authority,
                &clock,
                &roles,
                &ledger,
                second,
                false,
            )?;
            ([first, second], authority.mutation_fence())
        };
        clock.elapse_recovery_lease()?;
        let authority =
            SqliteAuthorityStore::open_serving_with_clock(&database, &locks, clock.port(false))?;
        let fence = authority.mutation_fence();
        assert!(fence.owner_epoch > old_fence.owner_epoch);
        let operations = Arc::new(authority.admission_operation_store());
        let kernel = configure(
            &authority,
            &clock,
            reopened,
            &receipts,
            &roles.executor,
            &remote_invocations,
            &roles.receipt,
            &origins,
        )?;
        let pending = Self {
            kernel,
            operations,
            authority,
            fence,
            callers,
            clock,
            remote_invocations,
            ledger,
            roles,
            origins,
            _directory: directory,
        };
        pending.require_originals()?;
        Ok(pending)
    }

    pub(super) fn require_originals(&self) -> TestResult {
        let [first, second] = &self.callers;
        assert!(first.id() < second.id());
        let page = self.operations.recovery_page(AdmissionRecoveryPageQuery {
            not_after_unix_ms: self.clock.now(),
            candidate_limit: 2,
            after_operation_id: None,
            fence: &self.fence,
        })?;
        let [first_page, second_page] = page.operations.as_slice() else {
            return Err("exact two retained caller recovery candidates required".into());
        };
        assert_eq!(page.scanned_candidates, 2);
        assert_eq!(first_page.binding().operation_id(), first.id());
        assert_eq!(second_page.binding().operation_id(), second.id());
        for caller in &self.callers {
            let operation = self
                .operations
                .load_by_operation_id(caller.id())?
                .ok_or("original qualified caller")?;
            assert_eq!(operation, caller.original_operation);
            assert_eq!(operation.state(), AdmissionOperationState::Finalizing);
            assert_eq!(
                operation.dispatch_commit(),
                Some(&caller.authorization.authorization.committed.dispatch_commit)
            );
            let (_, original) = self
                .operations
                .load_retained_tool_request(caller.id(), &self.fence, self.clock.now())?
                .ok_or("original fenced caller request")?;
            let raw = self
                .authority
                .tool_outcome_store()
                .load_raw_invocation_by_operation(caller.id())?
                .ok_or("original qualified caller report")?;
            let blob = raw.canonical_blob()?;
            if blob != caller.original_blob {
                return Err("sealed caller return changed".into());
            }
            let persisted = raw.to_persisted();
            let evidence = persisted
                .caller_delivery_evidence
                .ok_or("authenticated caller report evidence")?;
            assert_eq!(evidence.authorization, caller.authorization);
            assert_eq!(evidence.report, caller.report);
            evidence.report.verify(
                &caller.authorization,
                &self.roles.snapshot,
                &self.roles.executor,
                &caller.invocation,
            )?;
            let digest = sha256_hex(&caller.report.canonical_bytes()?);
            assert_eq!(
                persisted
                    .receipt_metadata_snapshot
                    .as_ref()
                    .and_then(|m| m.pointer("/caller_delivery/report_digest"))
                    .and_then(serde_json::Value::as_str),
                Some(digest.as_str())
            );
            assert_eq!(
                persisted.request_canonical_json.as_bytes(),
                canonical_json_bytes(original.request_for_revalidation())?.as_slice()
            );
            assert_eq!(
                operation.binding().request_binding_hash(),
                &caller
                    .authorization
                    .authorization
                    .invocation
                    .request_binding_hash
            );
            assert_eq!(
                canonical_json_bytes(&original.request_for_revalidation().capability)?,
                canonical_json_bytes(&caller.request.capability)?
            );
            assert_eq!(
                original.request_for_revalidation().arguments,
                caller.request.arguments
            );
            assert_eq!(
                self.authority
                    .tool_outcome_store()
                    .lookup_by_operation(caller.id())?
                    .ok_or("original returned outcome")?
                    .disposition(),
                &chio_kernel::tool_outcome::ResolvedToolOutcomeV1::Returned
            );
            assert_eq!(
                self.authority
                    .tool_outcome_store()
                    .lookup_post_return_evaluation(caller.id())?,
                None
            );
            assert_eq!(
                self.operations
                    .load_recovery_status(caller.id(), &self.fence, self.clock.now())?,
                None
            );
            assert_eq!(
                self.operations
                    .load_payment_journal(caller.id().as_str(), &self.fence)?,
                None
            );
            assert_eq!(caller.effects.load(Ordering::SeqCst), 1);
        }
        assert_eq!(self.remote_invocations.load(Ordering::SeqCst), 0);
        Ok(())
    }

    pub(super) fn snapshot(&self) -> TestResult<Vec<Snapshot>> {
        self.callers
            .iter()
            .map(|caller| {
                let outcomes = self.authority.tool_outcome_store();
                let raw = outcomes
                    .load_raw_invocation_by_operation(caller.id())?
                    .ok_or("snapshot retained caller output")?;
                Ok(Snapshot {
                    operation: self
                        .operations
                        .load_by_operation_id(caller.id())?
                        .ok_or("snapshot caller operation")?,
                    raw_digest: sha256_hex(raw.canonical_blob()?.bytes()),
                    outcome: outcomes
                        .lookup_by_operation(caller.id())?
                        .ok_or("snapshot caller outcome")?,
                    evaluation: outcomes.lookup_post_return_evaluation(caller.id())?,
                    status: self.operations.load_recovery_status(
                        caller.id(),
                        &self.fence,
                        self.clock.now(),
                    )?,
                    usage: self
                        .authority
                        .budget_store()
                        .get_usage(&caller.request.capability.id, 0)?,
                    effects: caller.effects.load(Ordering::SeqCst),
                })
            })
            .collect()
    }

    pub(super) fn finish_fresh_caller(&self) -> TestResult {
        let subject = Keypair::generate();
        let child_scope = scope();
        let cap = if self.roles.root_scope.authorizes_delegation() {
            // The ancestor fixture pins Invoke + Delegate. This independent
            // direct token proves its reduction to Invoke without a new root.
            let signer = self.roles.snapshot.authorities().capability();
            let issued_at = self.clock.now() / 1_000;
            CapabilityToken::sign_attenuated(
                self.roles.narrowed_body(CapabilityTokenBody {
                    id: "fresh-direct-caller-after-ancestor-recovery".to_owned(),
                    issuer: signer.public_key()?.id(),
                    subject: subject.public_key().id(),
                    scope: child_scope,
                    issued_at,
                    expires_at: issued_at
                        .checked_add(300)
                        .ok_or("fresh caller validity overflow")?,
                    delegation_chain: Vec::new(),
                    aggregate_invocation_budget: None,
                })?,
                signer,
            )?
        } else {
            self.kernel
                .issue_capability(&subject.public_key(), child_scope, 300)?
        };
        let mut request = request(&cap);
        request.request_id = "unrelated-fresh-cap-after-retained-caller".into();
        let reserved = self.kernel.reserve_caller_execution_blocking(&request)?;
        assert_eq!(reserved.verdict, Verdict::Allow);
        assert!(reserved.receipt.verify_signature(&self.roles.receipt)?);
        let nonce = reserved
            .execution_nonce
            .ok_or("fresh original caller nonce")?;
        let invocation =
            crate::reserved_caller_invocation(&self.authority, &request, &nonce, self.clock.now())?;
        let authorization = match self
            .kernel
            .start_caller_execution_blocking(&nonce, &request.arguments)?
        {
            CallerStartResponse::Authorized(value) => *value,
            CallerStartResponse::Denied(_) => return Err("fresh unrelated caller denied".into()),
        };
        authorization.verify_for_claim(
            &self.roles.snapshot,
            &self.roles.executor,
            &invocation,
            self.clock.now(),
        )?;
        let count = AtomicU64::new(0);
        let report = self.ledger.execute_once(
            &authorization,
            &self.roles.snapshot,
            &invocation,
            &self.roles.executor_signer,
            || {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(CallerExecutionReport {
                    output: serde_json::json!({"fresh_caller_effect": true}),
                    realized_cost: None,
                })
            },
        )?;
        let response = self
            .kernel
            .reconcile_authenticated_caller_execution_blocking(&authorization, &report)?;
        assert_eq!(response.verdict, Verdict::Allow);
        assert_eq!(
            response.output,
            Some(chio_kernel::ToolCallOutput::Value(report.report.output))
        );
        assert!(response.receipt.verify_signature(&self.roles.receipt)?);
        assert_eq!(response.receipt.signer, self.roles.receipt.id());
        assert_eq!(response.receipt.capability_id, request.capability.id);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
