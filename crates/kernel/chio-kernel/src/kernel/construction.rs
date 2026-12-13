//! `ChioKernel` construction and configuration surface.
//!
//! Holds the kernel constructor, session/store accessors, and the
//! `set_*` / `with_*` / `register_*` configuration setters, including
//! federation, emergency-stop, DPoP, and execution-nonce wiring.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use chio_log_redact::redacted;
use dashmap::DashMap;

use super::authorities::{
    publication::{publish_next, publish_roots, select_request, AuthorityPublicationError},
    KernelAuthorities, KernelAuthoritiesError, KernelAuthoritySnapshot,
};
use super::*;
use chio_core_types::capability::attenuation::ScopeHash;
use chio_core_types::crypto::{AuthorityRole, KeyId, KeySet};
use std::collections::BTreeMap;

#[path = "construction/federation.rs"]
pub(super) mod federation;

#[cfg(test)]
#[path = "construction/claimant_tests.rs"]
mod claimant_tests;

// Freeze the runtime claimant at installation. It cannot establish the
// original signing authority for a retained operation after a restart.
pub(super) fn durable_admission_claimant(
    original: &KernelAuthoritySnapshot,
) -> Result<
    crate::admission_operation::AdmissionIdentifier,
    crate::admission_operation::AdmissionOperationError,
> {
    crate::admission_operation::execution_nonce_coordinator_id(original.dispatch_key())
}

fn receipt_evaluation_map_key(request_id: &str) -> String {
    current_receipt_evaluation_scope_key().map_or_else(
        || format!("request:{request_id}"),
        |evaluation_id| format!("evaluation:{evaluation_id}"),
    )
}

/// Failure to validate a kernel configuration or publish an authority change.
#[derive(Debug, thiserror::Error)]
pub enum KernelBuildError {
    #[error("invalid hot-path deadline config: {0}")]
    InvalidDeadlineConfig(String),
    #[error("invalid kernel authorities: {0}")]
    Authority(#[from] KernelAuthoritiesError),
    #[error(transparent)]
    SettlementRuntimeConfig(#[from] crate::SettlementRuntimeConfigError),
    #[error("the original authority snapshot is no longer current")]
    Stale,
}

impl From<AuthorityPublicationError> for KernelBuildError {
    fn from(error: AuthorityPublicationError) -> Self {
        match error {
            AuthorityPublicationError::Build(error) => Self::Authority(error),
            AuthorityPublicationError::Stale => Self::Stale,
        }
    }
}

fn validate_authority_requirements(
    authorities: &KernelAuthorities,
    checkpoint_batch_size: u64,
) -> Result<(), KernelAuthoritiesError> {
    if checkpoint_batch_size > 0 && authorities.checkpoint()?.is_none() {
        return Err(KernelAuthoritiesError::MissingSlot {
            role: AuthorityRole::Checkpoint,
        });
    }
    Ok(())
}

impl ChioKernel {
    pub(crate) fn with_sessions_read<R>(
        &self,
        f: impl FnOnce(&DashMap<SessionId, Arc<Session>>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        f(&self.sessions)
    }

    pub(crate) fn with_sessions_write<R>(
        &self,
        f: impl FnOnce(&DashMap<SessionId, Arc<Session>>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        f(&self.sessions)
    }

    pub(crate) fn with_session<R>(
        &self,
        session_id: &SessionId,
        f: impl FnOnce(&Arc<Session>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let session = self
            .sessions
            .get(session_id)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or_else(|| KernelError::UnknownSession(session_id.clone()))?;
        f(&session)
    }

    /// Resolve the tenant_id for a given session by walking its
    /// authenticated auth context into the enterprise identity's tenant
    /// claim. Returns `None` for single-tenant / anonymous sessions, for
    /// unknown session IDs, or when the caller did not supply one.
    ///
    /// Tenant_id is taken from the OAuth bearer's `enterprise_identity`
    /// (preferred, richer SSO claims) and falls back to the OAuth
    /// `federated_claims.tenant_id` when the IdP surfaces only the minimal
    /// federated claim set. Both sources originate from the authenticated
    /// session -- never from caller-provided request fields, because
    /// caller choice would defeat the isolation guarantee.
    pub(crate) fn resolve_tenant_id_for_session(
        &self,
        session_id: Option<&SessionId>,
    ) -> Option<String> {
        let id = session_id?;
        self.with_session(id, |session| {
            let auth_context = session.auth_context();
            Ok(extract_tenant_id_from_auth_context(&auth_context))
        })
        .ok()
        .flatten()
    }

    pub(crate) fn scope_receipt_tenant_id_for_request(
        &self,
        request_id: &str,
        tenant_id: Option<String>,
    ) -> ScopedKernelReceiptTenantId {
        let scope_key = receipt_evaluation_map_key(request_id);
        let previous = match tenant_id {
            Some(tenant_id) => self.receipt_tenant_ids.insert(scope_key.clone(), tenant_id),
            None => self
                .receipt_tenant_ids
                .remove(&scope_key)
                .map(|(_, previous)| previous),
        };
        ScopedKernelReceiptTenantId {
            scope_key,
            tenant_ids: Arc::clone(&self.receipt_tenant_ids),
            previous,
        }
    }

    /// Install the session's current anchor for receipts signed in this
    /// evaluation. No session, or a session that no longer exists, clears it,
    /// so an evaluation never inherits another evaluation's anchor and its
    /// receipts carry no block.
    pub(crate) fn scope_receipt_session_anchor_for_request(
        &self,
        request_id: &str,
        session_id: Option<&SessionId>,
    ) -> ScopedKernelReceiptSessionAnchor {
        let anchor = session_id
            .and_then(|session_id| {
                self.sessions
                    .get(session_id)
                    .map(|entry| Arc::clone(entry.value()))
            })
            .map(|session| session.session_anchor().reference());
        let scope_key = receipt_evaluation_map_key(request_id);
        let previous = match anchor {
            Some(anchor) => self
                .receipt_session_anchors
                .insert(scope_key.clone(), anchor),
            None => self
                .receipt_session_anchors
                .remove(&scope_key)
                .map(|(_, previous)| previous),
        };
        ScopedKernelReceiptSessionAnchor {
            scope_key,
            anchors: Arc::clone(&self.receipt_session_anchors),
            previous,
        }
    }

    pub(crate) fn receipt_session_anchor_for_request(
        &self,
        request_id: Option<&str>,
    ) -> Option<chio_core::session::SessionAnchorReference> {
        request_id.and_then(|request_id| {
            self.receipt_session_anchors
                .get(&receipt_evaluation_map_key(request_id))
                .map(|entry| entry.value().clone())
        })
    }

    pub(crate) fn receipt_tenant_id_for_request(&self, request_id: Option<&str>) -> Option<String> {
        request_id.and_then(|request_id| {
            let scope_key = receipt_evaluation_map_key(request_id);
            self.receipt_tenant_ids
                .get(&scope_key)
                .map(|entry| entry.value().clone())
        })
    }

    pub(crate) fn with_session_mut<R>(
        &self,
        session_id: &SessionId,
        f: impl FnOnce(&Arc<Session>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        self.with_session(session_id, f)
    }

    pub(crate) fn with_budget_store<R>(
        &self,
        f: impl FnOnce(&dyn BudgetStore) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let _guard = match self.budget_store_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(self.budget_store.as_ref())
    }

    pub(crate) fn with_revocation_store<R>(
        &self,
        f: impl FnOnce(&dyn RevocationStore) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        f(self.revocation_store.as_ref())
    }

    pub(in crate::kernel) fn lock_receipt_publication(
        &self,
        replay: bool,
    ) -> Result<super::publication_sync::PublicationGuard<'_>, KernelError> {
        self.publication_sync
            .publication(self.receipt_store.is_some(), replay)
    }

    pub(crate) fn allocate_runtime_trace_source_sequence(&self) -> Result<u64, KernelError> {
        self.runtime_trace_sequence
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                current.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| {
                KernelError::Internal("runtime trace source sequence overflow".to_string())
            })
    }

    pub(crate) fn with_receipt_store<R>(
        &self,
        f: impl FnOnce(&dyn ReceiptStore) -> Result<R, KernelError>,
    ) -> Result<Option<R>, KernelError> {
        let Some(store) = self.receipt_store.as_ref() else {
            return Ok(None);
        };
        f(store.as_ref()).map(Some)
    }

    /// Build using the same validation as all other constructors.
    pub fn try_new(config: KernelConfig) -> Result<Self, KernelBuildError> {
        Self::new(config)
    }

    /// Select once at admission and retain this snapshot until completion.
    #[must_use]
    pub(crate) fn authority_snapshot(&self) -> Arc<KernelAuthoritySnapshot> {
        select_request(&self.authorities)
    }

    /// Borrow the Capability slot from the same selection as admission.
    pub(super) fn local_capability_authority<'s>(
        &self,
        snapshot: &'s KernelAuthoritySnapshot,
    ) -> LocalCapabilityAuthority<'s> {
        LocalCapabilityAuthority::new_with_clock(snapshot, self.clock.clone())
    }

    /// Publish only against the exact snapshot used to prepare this change.
    /// A stale writer must reconsider the new policy before attempting again.
    pub(crate) fn reload_authorities(
        &self,
        original: &Arc<KernelAuthoritySnapshot>,
        authorities: Arc<KernelAuthorities>,
        verify_only_keys: &BTreeMap<AuthorityRole, KeySet>,
        capability_issuers: &KeySet,
        capability_trust_roots: &BTreeMap<KeyId, ScopeHash>,
    ) -> Result<Arc<KernelAuthoritySnapshot>, KernelBuildError> {
        validate_authority_requirements(&authorities, self.checkpoint_batch_size)?;
        // Apply the installation rule to the candidate's frozen Receipt slot.
        // Historical verification keys cannot stand in for that slot.
        if let Some(runtime) = self.settlement_observer.as_ref() {
            let drain_keys = runtime.drain_keys();
            if !authorities
                .slot_keys()
                .any(|(role, key)| role == AuthorityRole::Receipt && drain_keys.contains(key))
            {
                return Err(crate::SettlementRuntimeConfigError::MissingCurrentReceiptKey.into());
            }
        }
        publish_next(
            &self.authorities,
            original,
            authorities,
            verify_only_keys,
            capability_issuers,
            capability_trust_roots,
        )
        .map_err(KernelBuildError::from)
    }

    /// Flush any queued receipt writes to durable storage, bounded by `timeout`.
    ///
    /// A shutdown drain calls this to prove the commit-actor queue is empty
    /// before the process exits. `Ok(None)` means no receipt store is
    /// configured; a configured store's flush error is surfaced rather than
    /// swallowed, so a drain can exit non-zero when a receipt might not be
    /// durable.
    pub fn flush_receipt_writes_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<crate::ReceiptFlushReport>, KernelError> {
        self.with_receipt_store(|store| {
            store
                .flush_receipt_writes_with_timeout(timeout)
                .map_err(KernelError::from)
        })
    }

    pub fn new(config: KernelConfig) -> Result<Self, KernelBuildError> {
        Self::new_with_clock(config, Arc::new(chio_security_types::clock::SystemClock))
    }

    pub fn new_with_clock(
        config: KernelConfig,
        clock: Arc<dyn chio_security_types::clock::Clock>,
    ) -> Result<Self, KernelBuildError> {
        config.deadlines.validate()?;
        let checkpoint_batch_size = config.checkpoint_batch_size;
        validate_authority_requirements(&config.authorities, checkpoint_batch_size)?;
        let receipt_mirror_capacity = config.memory_budget_receipt_mirror_capacity();
        let federation_cache_capacity = config.memory_budget_federation_cache_capacity();
        let federation_cache_idle_ttl = config.memory_budget_federation_cache_idle_ttl_secs();
        let snapshot = KernelAuthoritySnapshot::new_with_roots(
            config.authorities,
            &config.verify_only_keys,
            &config.capability_issuers,
            &config.capability_trust_roots,
        )?;
        info!("initializing Chio kernel");
        // WYSIWYS: the async signer admits exactly what the inline
        // signer admits, then bounds queue memory by an AGGREGATE byte budget.
        //
        // - Per-request cap = 0 (unlimited). The inline `build_and_sign_receipt`
        //   path applies NO preimage cap, and `max_stream_total_bytes` limits
        //   *raw stream bytes*, a different unit from the *preimage bytes* a
        //   queued request holds (a stream receipt's preimage is the
        //   concatenation of 64-char per-chunk digests, not the raw payload).
        //   Comparing a preimage length against `max_stream_total_bytes` would
        //   falsely reject stream receipts the inline signer accepts (case 3),
        //   and a `max_stream_total_bytes == 0` ("unlimited") config must not
        //   collapse to a 1-byte cap (case 2). So we disable the per-request
        //   cap and let the aggregate budget bound memory instead.
        // - Aggregate budget tracks the configured stream/output max (saturating
        //   into `usize`), with a non-zero floor so a `0` ("unlimited") stream
        //   config still bounds queued memory at the documented default rather
        //   than growing unbounded (case 1). Always BOUNDED.
        let configured_stream_max =
            usize::try_from(config.max_stream_total_bytes).unwrap_or(usize::MAX);
        let signing_queued_budget = if configured_stream_max == 0 {
            signing_task::DEFAULT_MAX_SIGNING_QUEUED_BYTES
        } else {
            configured_stream_max
        };
        let signing_task = Arc::new(
            signing_task::SigningTaskHandle::with_capacity_max_content_and_queued_bytes(
                signing_task::DEFAULT_SIGNING_CHANNEL_CAPACITY,
                /* per-request cap */ 0,
                signing_queued_budget,
            ),
        );
        let rss_soft_limit_bytes = config.memory_budget.rss_soft_limit_bytes;
        let rss_sample_interval_secs = config.memory_budget.rss_sample_interval_secs;
        // Build the bounded-structure gauges first so they can be shared between
        // each structure and the telemetry / registry readers.
        let receipt_mirror_gauge;
        let child_receipt_mirror_gauge;
        let federation_dsse_envelopes_gauge;
        let mut kernel = Self {
            clock: clock.clone(),
            clock_fence: Arc::new(Mutex::new(chio_security_types::clock::ClockFence::default())),
            authorities: Arc::new(ArcSwap::from_pointee(snapshot)),
            config: kernel_struct::KernelRuntimeConfig {
                max_delegation_depth: config.max_delegation_depth,
                policy_hash: config.policy_hash,
                allow_sampling: config.allow_sampling,
                allow_sampling_tool_use: config.allow_sampling_tool_use,
                allow_elicitation: config.allow_elicitation,
                max_stream_duration_secs: config.max_stream_duration_secs,
                max_stream_total_bytes: config.max_stream_total_bytes,
                require_web3_evidence: config.require_web3_evidence,
                allow_ephemeral_receipt_log: config.allow_ephemeral_receipt_log,
                allow_ephemeral_revocation_store: config.allow_ephemeral_revocation_store,
                retention_config: config.retention_config,
                memory_budget: config.memory_budget,
                deadlines: config.deadlines,
            },
            durable_admission_mode: crate::admission_operation::DurableAdmissionMode::default(),
            durable_admission_runtime: None,
            #[cfg(feature = "admission-test-support")]
            durable_finalization_cutpoint_hook: None,
            #[cfg(feature = "admission-test-support")]
            caller_execution_checkpoint_hook: None,
            #[cfg(feature = "admission-test-support")]
            native_egress_checkpoint_hook: None,
            #[cfg(feature = "admission-test-support")]
            native_capture_checkpoint_hook: None,
            #[cfg(any(test, feature = "admission-test-support"))]
            unsafe_ephemeral_financial_dispatch: false,
            guards: std::sync::Arc::new(Vec::new()),
            post_invocation_pipeline: crate::post_invocation::PostInvocationPipeline::new(),
            budget_store: Arc::new(InMemoryBudgetStore::with_clock(clock.clone())),
            budget_store_lock: Mutex::new(()),
            admission_operation_store: None,
            approval_store: None,
            dispatch_worker_count: 1,
            revocation_store: Arc::new(InMemoryRevocationStore::new()),
            capability_issuance_admission_authority: None,
            active_response_requirement_resolver: None,
            active_response_finding_authority: None,
            active_response_submission_authority: None,
            active_response_executor: None,
            active_response_executor_generation_floor: 0,
            governed_active_response_plans_enabled: false,
            security_invocation_context_authority: None,
            tool_servers: HashMap::new(),
            recovery_tool_servers: HashMap::new(),
            resource_providers: Vec::new(),
            prompt_providers: Vec::new(),
            opening_sessions: DashMap::new(),
            sessions: DashMap::new(),
            receipt_log: {
                let gauge = chio_bounded::SizeGauge::new();
                receipt_mirror_gauge = gauge.clone();
                Arc::new(Mutex::new(ReceiptLog::with_capacity(receipt_mirror_capacity, gauge)))
            },
            child_receipt_log: {
                let gauge = chio_bounded::SizeGauge::new();
                child_receipt_mirror_gauge = gauge.clone();
                Arc::new(Mutex::new(ChildReceiptLog::with_capacity(
                    receipt_mirror_capacity,
                    gauge,
                )))
            },
            receipt_mirror_gauge,
            child_receipt_mirror_gauge,
            post_effect_evidence: Mutex::new(None),
            post_effect_host_budget: super::effect_obligation::evidence::PostEffectEvidenceBudget::process_default(),
            receipt_store: None,
            publication_sync: Arc::new(super::publication_sync::PublicationSync::default()),
            retention_maintenance: None,
            payment_adapter: None,
            finding_purchase_verifier: None,
            finding_recovery_verifier: None,
            finding_status_proof_verifier: None,
            finding_delivery_receipt_authorities: Vec::new(),
            #[cfg(feature = "finding-market")]
            finding_pool_allocation_authority: None,
            #[cfg(feature = "finding-market")]
            finding_pool_ledger: None,
            #[cfg(feature = "finding-market")]
            finding_pool_outbox_worker_id: uuid::Uuid::now_v7().to_string(),
            #[cfg(feature = "finding-market")]
            finding_pool_mutation_receipt_flush_lock: Mutex::new(()),
            price_oracle: None,
            runtime_admission_hook: None,
            caller_executor: None,
            swarm_admission_required: false,
            security_pre_dispatch_policy: SecurityPreDispatchPolicy::Optional,
            security_pre_dispatch_hook: None,
            runtime_admission_readiness_timeout: Duration::from_millis(
                DEFAULT_RUNTIME_ADMISSION_READINESS_TIMEOUT_MS,
            ),
            runtime_trace_observer: None,
            runtime_trace_sequence: Arc::new(AtomicU64::new(0)),
            attestation_trust_policy: None,
            checkpoint_batch_size,
            checkpoint_seq_counter: AtomicU64::new(0),
            last_checkpoint_seq: AtomicU64::new(0),
            dpop_authority: None,
            execution_nonce_config: None,
            execution_nonce_store: None,
            governed_approval_authority: None,
            governed_approvers: Vec::new(),
            governed_approval_tenant: None,
            approval_replay_store: Some(Box::new(
                crate::governed_approval_replay::InMemoryGovernedApprovalReplayStore::with_default_capacity(
                    clock.clone(),
                ),
            )),
            threshold_approval_requirement_resolver: None,
            threshold_approval_policy_configured: false,
            threshold_governed_approvals_enabled: false,
            threshold_approval_policy_authorities: Vec::new(),
            governed_security_runtime_generation: 0,
            supplemental_quota_verifier: None,
            supplemental_admission_participant: None,
            stop_control: crate::stop::StopControl::process_local(),
            lock_poison: chio_supervisor::HealthFlag::new(true),
            memory_provenance: None,
            federation_peers: ArcSwap::from_pointee(HashMap::new()),
            federation_cosigner: None,
            federation_dsse_envelopes: {
                let gauge = chio_bounded::SizeGauge::new();
                federation_dsse_envelopes_gauge = gauge.clone();
                Mutex::new(chio_bounded::BoundedMap::new(
                    federation_cache_capacity,
                    federation_cache_idle_ttl,
                    gauge,
                ))
            },
            federation_dsse_envelopes_gauge,
            federation_artifact_store: None,
            receipt_tenant_ids: Arc::new(DashMap::new()),
            receipt_session_anchors: Arc::new(DashMap::new()),
            receipt_federation_admissions: Arc::new(DashMap::new()),
            federation_local_kernel_id: ArcSwap::from_pointee(Option::<String>::None),
            signing_task,
            settlement_observer: None,
            revocation_view: None,
            budget_registry: Mutex::new(chio_kernel_core::InMemoryBudgetRegistry::new()),
            reserved_sibling_shares: Mutex::new(HashMap::new()),
            local_tool_calls: None,
            mediated_reservations: Default::default(),
            restart_reserved_hold_gate: Mutex::new(kernel_struct::RestartReservedHoldGate::Clear),
            rss_shed: Arc::new(AtomicBool::new(false)),
            rss_sampler: None,
            receipt_writer_watchdog: std::sync::Arc::new(
                receipt_writer_watchdog::ReceiptWriterWatchdogHandle::new(),
            ),
        };
        // Start the RSS soft-ceiling sampler only when a limit is configured; with
        // no limit set, no thread is spawned.
        if let Some(limit) = rss_soft_limit_bytes {
            kernel.rss_sampler = Some(kernel_struct::RssSamplerHandle::spawn(
                Arc::clone(&kernel.rss_shed),
                limit,
                rss_sample_interval_secs,
            ));
        }
        Ok(kernel)
    }

    pub(crate) fn ensure_federated_receipt_persistence_ready(
        &self,
        remote_kernel_id: Option<&str>,
    ) -> Result<(), KernelError> {
        if remote_kernel_id.is_none() {
            return Ok(());
        }
        match &self.receipt_store {
            None => Err(KernelError::Internal(
                "federated receipt persistence unavailable: no durable receipt store configured"
                    .to_string(),
            )),
            Some(store) if store.writer_serving_closed() => Err(KernelError::Internal(
                "federated receipt persistence degraded: commit writer is not serving".to_string(),
            )),
            Some(_) => Ok(()),
        }
    }

    /// Record that a trusted-computing-base lock was found poisoned. A poisoned
    /// lock means a panic unwound while the lock was held, so the state it guards
    /// may be half-mutated. Trip the persistent degraded flag so the pre-dispatch
    /// gate fails subsequent evaluations closed rather than proceeding on the
    /// recovered state.
    pub(crate) fn record_tcb_lock_poison(&self, lock: &str) {
        self.lock_poison.record_failure(
            format!("{lock} lock poisoned by a prior panic"),
            chio_supervisor::now_unix_ms(),
            0,
        );
    }

    /// Pre-dispatch gate: deny before dispatch once any TCB lock has been found
    /// poisoned, so no evaluation proceeds on state a panicking thread may have
    /// left half-mutated. Recovery is operator-visible only.
    pub(crate) fn ensure_tcb_locks_healthy(&self) -> Result<(), KernelError> {
        if self.lock_poison.is_serving_closed() {
            return Err(KernelError::Internal(
                "trusted state degraded: a TCB lock was poisoned by a prior panic".to_string(),
            ));
        }
        Ok(())
    }

    pub(crate) fn ensure_receipt_persistence_ready(&self) -> Result<(), KernelError> {
        if let Some(store) = &self.receipt_store {
            // A known-dead or degraded commit writer denies at the door: the tool
            // never runs, so no side effect occurs without a durable receipt path.
            if store.writer_serving_closed() {
                return Err(KernelError::Internal(
                    "durable receipt persistence degraded: commit writer is not serving"
                        .to_string(),
                ));
            }
        }
        if self.receipt_store.is_none() && !self.config.allow_ephemeral_receipt_log {
            return Err(KernelError::Internal(
                "durable receipt persistence unavailable: no receipt store configured".to_string(),
            ));
        }
        // A configured store is not enough: if the commit writer is wedged,
        // saturated, or dead, dispatching would run a tool side effect that
        // could never be durably receipted. Deny before that happens.
        // `receipt_writer_liveness` samples the store directly when no watchdog
        // has published a verdict, so the gate fails closed on a wedged writer
        // whether or not the host started the background watchdog.
        let liveness = self.receipt_writer_liveness();
        if liveness.healthy() {
            Ok(())
        } else {
            Err(KernelError::ReceiptWriterUnavailable(format!(
                "receipt commit writer is {liveness:?}; denying before dispatch"
            )))
        }
    }

    /// Receipt-writer liveness verdict the pre-dispatch gate reads. Prefers the
    /// watchdog's most recent published verdict; when no watchdog is running the
    /// published verdict stays `Unknown`, which the gate would otherwise treat as
    /// permissive. Fall back to sampling the installed store directly in that
    /// case so a durable store with a wedged commit writer is denied regardless
    /// of whether the host started the watchdog. A store without an async writer
    /// reports `Unknown` from the sample too, preserving the permissive behavior
    /// for writer-less stores.
    pub(crate) fn receipt_writer_liveness(&self) -> crate::receipt_store::ReceiptWriterLiveness {
        let published = self.receipt_writer_watchdog.current();
        if published != crate::receipt_store::ReceiptWriterLiveness::Unknown {
            return published;
        }
        self.sample_receipt_writer_liveness()
    }

    /// Sample the installed store's commit-writer liveness against the configured
    /// stall threshold. Reads the store's in-memory writer counters, so it is
    /// cheap enough to run inline on the pre-dispatch path. Returns `Unknown`
    /// when no store is installed or the store has no async writer.
    fn sample_receipt_writer_liveness(&self) -> crate::receipt_store::ReceiptWriterLiveness {
        let stall_threshold =
            std::time::Duration::from_millis(self.config.deadlines.receipt_writer_stall_ms);
        match self.with_receipt_store(|store| Ok(store.writer_liveness(stall_threshold))) {
            Ok(Some(verdict)) => verdict,
            _ => crate::receipt_store::ReceiptWriterLiveness::Unknown,
        }
    }

    /// Sample the installed store's writer liveness once and publish it into the
    /// gate's cell, without spawning the background poll task. Test-only shim so
    /// the pre-dispatch gate can be exercised deterministically.
    #[cfg(test)]
    pub(crate) fn refresh_receipt_writer_liveness_for_test(&self) {
        self.receipt_writer_watchdog
            .publish(self.sample_receipt_writer_liveness());
    }

    /// Whether the background receipt-writer watchdog poll task is installed.
    #[cfg(test)]
    pub(crate) fn receipt_writer_watchdog_is_running(&self) -> bool {
        self.receipt_writer_watchdog.is_running()
    }

    /// Start the receipt-writer liveness watchdog. Opt-in: the hosting edge
    /// calls this in an async context. It polls the store's liveness on the
    /// configured cadence and publishes the verdict the pre-dispatch gate reads.
    pub fn spawn_receipt_writer_watchdog(self: &std::sync::Arc<Self>) {
        // The watchdog polls on a `tokio::time::interval`, which panics in a
        // runtime built without a time driver. Skip the background poll in that
        // case rather than crash the host: the pre-dispatch gate already falls
        // back to sampling the store's writer liveness directly when no verdict
        // is published, so a timerless host stays fail-closed without the task.
        if !super::dispatch::dispatch_timer_available() {
            return;
        }
        let poll =
            std::time::Duration::from_millis(self.config.deadlines.receipt_writer_poll_ms.max(1));
        // Hold a weak reference between ticks. The kernel owns this task's join
        // handle, so a strong reference here would form a cycle (kernel -> handle
        // -> task -> kernel) that keeps the kernel and its receipt store alive
        // forever when the last external Arc is dropped without calling
        // shutdown(). Upgrade only to take a sample, then release before awaiting
        // the next tick, and exit once the kernel is gone.
        let kernel = std::sync::Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll);
            loop {
                ticker.tick().await;
                let Some(kernel) = kernel.upgrade() else {
                    return;
                };
                let verdict = kernel.sample_receipt_writer_liveness();
                kernel.receipt_writer_watchdog.publish(verdict);
            }
        });
        self.receipt_writer_watchdog.set_join_handle(handle);
    }

    pub(crate) fn ensure_revocation_durability_ready(&self) -> Result<(), KernelError> {
        // A remote revocation view (federation/oracle) is consulted on every
        // delegated dispatch and is re-synced from its source after a restart, so
        // an installed view is itself a durable revocation source: it satisfies
        // the gate even when the local per-row store is the default in-memory one.
        if self.revocation_view.is_some() {
            return Ok(());
        }
        let ephemeral = self.with_revocation_store(|store| Ok(store.is_ephemeral()))?;
        if !ephemeral || self.config.allow_ephemeral_revocation_store {
            return Ok(());
        }
        Err(KernelError::Internal(
            "durable revocation state unavailable: no revocation store configured".to_string(),
        ))
    }

    pub(crate) fn scope_receipt_federation_admission_for_request(
        &self,
        request_id: &str,
        admission: ReceiptFederationAdmission,
    ) -> ScopedKernelReceiptFederationAdmission {
        let scope_key = receipt_evaluation_map_key(request_id);
        let previous = self
            .receipt_federation_admissions
            .insert(scope_key.clone(), admission);
        ScopedKernelReceiptFederationAdmission {
            scope_key,
            admissions: Arc::clone(&self.receipt_federation_admissions),
            previous,
        }
    }

    pub(crate) fn receipt_federation_admission_for_request(
        &self,
        request_id: &str,
        remote_kernel_id: Option<&str>,
    ) -> Option<ReceiptFederationAdmission> {
        let scope_key = receipt_evaluation_map_key(request_id);
        let admission = self
            .receipt_federation_admissions
            .get(&scope_key)
            .map(|entry| entry.value().clone())?;
        if admission.remote_kernel_id.as_deref() == remote_kernel_id {
            Some(admission)
        } else {
            None
        }
    }

    pub(crate) fn install_verified_treaty_material_for_request(
        &self,
        request_id: &str,
        material: VerifiedFederationTreatyMaterial,
    ) -> Result<(), KernelError> {
        let scope_key = receipt_evaluation_map_key(request_id);
        let mut admission = self
            .receipt_federation_admissions
            .get_mut(&scope_key)
            .ok_or_else(|| {
                KernelError::Internal(
                    "federation admission snapshot missing while installing verified treaty material"
                        .to_string(),
                )
            })?;
        admission.verified_treaty_material = Some(material);
        Ok(())
    }

    /// Resolve and snapshot federation receipt admission at the boundary.
    /// The returned snapshot must be carried through receipt persistence and
    /// federation cosigning; persistence must not re-resolve peer freshness
    /// after the tool has already executed.
    pub(crate) fn kernel_receipt_admission_for_remote(
        &self,
        remote_kernel_id: Option<&str>,
        now: u64,
    ) -> Result<ReceiptFederationAdmission, KernelError> {
        if let Some(remote) = remote_kernel_id {
            if let Some(peer) = self.federation_peer(remote, now) {
                return Ok(ReceiptFederationAdmission {
                    remote_kernel_id: Some(remote.to_string()),
                    peer: Some(peer),
                    verified_treaty_material: None,
                });
            }
            return Err(KernelError::Internal(format!(
                "named federation peer {remote} is not pinned fresh"
            )));
        }
        Ok(ReceiptFederationAdmission {
            remote_kernel_id: None,
            peer: None,
            verified_treaty_material: None,
        })
    }

    /// Install (or replace) the recursive-delegation oracle handle.
    /// Without a view, revocation checks use per-row `RevocationStore` lookups.
    /// Installing a [`chio_kernel_core::RevocationView`] makes the verifier
    /// consult it on every delegated dispatch.
    ///
    /// The handle is `Arc`-shared so federation gossip can install
    /// monotone snapshot updates without holding a kernel mutex.
    pub fn set_revocation_view(&mut self, view: std::sync::Arc<chio_kernel_core::RevocationView>) {
        self.revocation_view = Some(view);
    }

    /// Borrow the currently-installed revocation view, if any.
    #[must_use]
    pub fn revocation_view(&self) -> Option<&std::sync::Arc<chio_kernel_core::RevocationView>> {
        self.revocation_view.as_ref()
    }

    /// Borrow the kernel's mpsc-backed signing-task handle.
    ///
    /// Internal callers submit `ChioReceiptBody` payloads through this handle
    /// and `.await` the signed `ChioReceipt`. The underlying tokio task is
    /// spawned lazily on the first call.
    ///
    /// Not exposed publicly: callers should go through
    /// [`Self::sign_receipt_via_channel`] so the channel boundary stays an implementation detail of the kernel crate.
    /// Crash-recovery tests reach this directly.
    #[allow(dead_code)]
    pub(crate) fn signing_task_handle(&self) -> &signing_task::SigningTaskHandle {
        &self.signing_task
    }

    /// Sign a [`ChioReceiptBody`] off the kernel critical path via the
    /// mpsc-backed signing task.
    ///
    /// Producers `.await` on bounded backpressure rather than on a
    /// receipt-log mutex. Returns
    /// `Err(KernelError::ReceiptSigningFailed)` if the signing step
    /// itself rejected the body (for example, its signer differs from
    /// the selected Receipt slot) and
    /// `Err(KernelError::Internal)` if the signing task is no longer
    /// running.
    ///
    /// This method is async because it `.await`s on the channel send
    /// (backpressure) and on the oneshot reply. The caller must run
    /// inside a tokio runtime, as the public `evaluate_tool_call` entrypoint
    /// does.
    ///
    /// `canonical_content` is the exact byte preimage `body.content_hash` was
    /// derived from. The signing task recomputes `sha256_hex(canonical_content)`
    /// inside the trust boundary and refuses to sign on mismatch (WYSIWYS,
    /// ), so this channel path is as fail-closed as the inline
    /// `build_and_sign_receipt` path.
    pub async fn sign_receipt_via_channel(
        &self,
        body: ChioReceiptBody,
        canonical_content: Vec<u8>,
    ) -> Result<ChioReceipt, KernelError> {
        let snapshot = self.authority_snapshot();
        self.sign_receipt_via_channel_with_snapshot(snapshot, body, canonical_content)
            .await
    }

    /// For a request already admitted under a specific snapshot, preserve
    /// that selection through queueing, backpressure and signature creation.
    pub(crate) async fn sign_receipt_via_channel_with_snapshot(
        &self,
        snapshot: Arc<KernelAuthoritySnapshot>,
        body: ChioReceiptBody,
        canonical_content: Vec<u8>,
    ) -> Result<ChioReceipt, KernelError> {
        self.signing_task
            .sign(snapshot, body, canonical_content)
            .await
    }

    /// Drain the in-flight signing-task queue and join the task. After this
    /// call, every signing request that successfully `.send().await`-ed before
    /// shutdown has been signed and replied to; new sends surface
    /// `KernelError::Internal`.
    ///
    /// Idempotent: safe to call more than once. Safe to call on a
    /// kernel whose signing task was never spawned (no signing
    /// happened); in that case shutdown is a no-op.
    ///
    /// Note: shutdown does NOT mark the kernel as terminally stopped
    /// for other paths (capability validation, guard pipeline, store
    /// lookups). Operators that want a hard stop should call
    /// [`Self::emergency_stop`] in addition.
    pub async fn shutdown(&self) {
        self.signing_task.shutdown().await;
        self.receipt_writer_watchdog.shutdown().await;
    }

    pub fn set_receipt_store(
        &mut self,
        receipt_store: Box<dyn ReceiptStore>,
    ) -> Result<(), KernelError> {
        self.set_receipt_store_handle(Arc::from(receipt_store))
    }

    pub fn configure_durable_admission(
        &mut self,
        mode: crate::admission_operation::DurableAdmissionMode,
        unsafe_development: bool,
    ) -> Result<(), crate::admission_operation::AdmissionOperationError> {
        let receipts = if self.config.allow_ephemeral_receipt_log {
            crate::admission_operation::AdmissionReceiptPersistence::Ephemeral
        } else {
            crate::admission_operation::AdmissionReceiptPersistence::Durable
        };
        self.durable_admission_mode = mode.validate_configuration(unsafe_development, receipts)?;
        Ok(())
    }

    #[must_use]
    pub fn durable_admission_mode(&self) -> crate::admission_operation::DurableAdmissionMode {
        self.durable_admission_mode
    }

    /// Whether durable admission stores are installed, so strict execution
    /// requests run as durable operations.
    #[must_use]
    pub fn has_durable_admission_store(&self) -> bool {
        self.durable_admission_runtime.is_some()
    }

    /// Install the fenced stores and independent original admission sources.
    /// Restart processing requires a full enrolled tool admission in addition
    /// to the operation's Receipt and Dispatch pins. No store read supplies it.
    pub fn set_durable_admission_store(
        &mut self,
        store: Arc<dyn crate::receipt_store::QualifiedAdmissionProjectionStore>,
        outcome_store: Arc<dyn crate::tool_outcome::QualifiedToolOutcomeStore>,
        fence: crate::admission_operation::StoreMutationFence,
        original_authorities: Arc<dyn crate::admission_operation::OriginalAdmissionAuthorities>,
        original_tool_recoveries: Arc<dyn crate::OriginalToolRecoveries>,
    ) -> Result<(), crate::admission_operation::AdmissionOperationError> {
        #[cfg(feature = "finding-market")]
        if self.finding_pool_ledger.is_some() && self.durable_admission_runtime.is_some() {
            return Err(
                crate::admission_operation::AdmissionOperationError::FindingPoolLedgerAlreadyConfigured,
            );
        }
        let original = self.authority_snapshot();
        self.durable_admission_runtime = Some(DurableAdmissionRuntime::new(
            store,
            outcome_store,
            fence,
            &original,
            self.clock.clone(),
            self.clock_fence.clone(),
            (original_authorities, original_tool_recoveries),
        )?);
        Ok(())
    }

    /// Let financial holds cross the tool-server boundary without durable
    /// admission coverage.
    ///
    /// Test-support only. Ambiguous connector outcomes can retain budget or
    /// rail holds permanently because no recovery operation survives restart.
    #[cfg(any(test, feature = "admission-test-support"))]
    pub fn enable_unsafe_ephemeral_financial_dispatch_for_development(&mut self) {
        self.unsafe_ephemeral_financial_dispatch = true;
    }

    /// Whether financial dispatch may proceed without durable admission
    /// coverage. Always false outside test-support builds.
    pub(super) fn ephemeral_financial_dispatch_allowed(&self) -> bool {
        #[cfg(any(test, feature = "admission-test-support"))]
        {
            self.unsafe_ephemeral_financial_dispatch
        }
        #[cfg(not(any(test, feature = "admission-test-support")))]
        {
            false
        }
    }

    pub fn set_channel_terminal_authority(
        &mut self,
        authority: Arc<dyn crate::admission_operation::QualifiedChannelTerminalAuthority>,
    ) -> Result<(), KernelError> {
        let runtime = self.durable_admission_runtime.as_mut().ok_or_else(|| {
            KernelError::DurableAdmission(
                "channel terminal authority requires a durable admission store".to_owned(),
            )
        })?;
        runtime.set_channel_terminal_authority(authority);
        Ok(())
    }

    pub fn set_receipt_store_handle(
        &mut self,
        receipt_store: Arc<dyn ReceiptStore>,
    ) -> Result<(), KernelError> {
        self.try_set_receipt_store_handle(receipt_store)
    }

    pub fn try_set_receipt_store_handle(
        &mut self,
        receipt_store: Arc<dyn ReceiptStore>,
    ) -> Result<(), KernelError> {
        self.invalidate_idle_post_effect_evidence_worker()?;
        #[cfg(feature = "finding-market")]
        if self.finding_pool_ledger.is_some() {
            return Err(KernelError::Internal(
                "receipt store cannot be replaced after the finding pool ledger is configured"
                    .to_owned(),
            ));
        }
        if let Some(runtime) = self.settlement_observer.as_ref() {
            Self::validate_settlement_receipt_store(receipt_store.as_ref(), runtime)?;
        }
        match receipt_store.load_latest_checkpoint() {
            Ok(Some(checkpoint)) => {
                self.checkpoint_seq_counter
                    .store(checkpoint.body.checkpoint_seq, Ordering::SeqCst);
                self.last_checkpoint_seq
                    .store(checkpoint.body.batch_end_seq, Ordering::SeqCst);
            }
            Ok(None) => {
                self.checkpoint_seq_counter.store(0, Ordering::SeqCst);
                self.last_checkpoint_seq.store(0, Ordering::SeqCst);
            }
            Err(error) => {
                return Err(KernelError::Internal(format!(
                    "failed to hydrate checkpoint counters from receipt store: {error}"
                )));
            }
        }
        // Honor disabled checkpointing: KernelConfig
        // documents `checkpoint_batch_size = 0` as DISABLING automatic
        // checkpointing (non-web3 deployments). Only require a background signer
        // when checkpointing is enabled (batch_size > 0); with 0 the store
        // attaches with no checkpoint machinery. Web3-enabled deployments that
        // MUST checkpoint are separately guarded by
        // `validate_web3_evidence_prerequisites`, which rejects batch_size == 0.
        if self.checkpoint_batch_size > 0 && receipt_store.supports_kernel_signed_checkpoints() {
            let background_enabled = receipt_store
                .enable_background_checkpoints(
                    self.config.keypair.clone(),
                    self.checkpoint_batch_size,
                )
                .map_err(|error| {
                    KernelError::Internal(format!(
                        "failed to enable background receipt checkpoints: {error}"
                    ))
                })?;
            // Fail-closed: a store that claims checkpoint capability but did
            // not install a background signer (default hook returns
            // `Ok(false)`) would append forever without producing kernel-signed
            // Web3 checkpoints. Checkpoint production requires that background
            // signer, so reject an attachment that does not install it.
            if !background_enabled {
                return Err(KernelError::Internal(
                    "receipt store reports kernel-signed checkpoint support but did not install a \
                     background checkpoint signer; refusing to attach a store that would append \
                     without producing checkpoints"
                        .to_string(),
                ));
            }
        }
        // Spawn the retention maintenance worker only when retention is
        // configured; an unconfigured deployment gets no background thread.
        if let Some(config) = self.config.retention_config.clone() {
            // Fail-closed: prefix retention can only archive receipts already
            // covered by a kernel checkpoint (the archival watermark advances to
            // checkpoint boundaries). With automatic checkpointing disabled
            // (`checkpoint_batch_size == 0`) no background signer was installed
            // above, so the checkpoint chain can never advance past 0 and the
            // retention worker could never archive anything: the store would
            // serve forever under a policy it can never honor, silently retaining
            // every receipt. Reject the attach rather than run a retention policy
            // that can never advance its watermark.
            if self.checkpoint_batch_size == 0 {
                return Err(KernelError::Internal(
                    "KernelConfig.retention_config is set but automatic checkpointing is disabled \
                     (checkpoint_batch_size == 0); prefix retention can only archive \
                     checkpoint-covered receipts, so refusing to attach a store that could never \
                     advance its retention watermark"
                        .to_string(),
                ));
            }
            // Fail-closed: configured retention is a storage/compliance control.
            // A store whose rotate_receipts is the default unsupported implementation would
            // attach and then only log "retention not supported" on every worker
            // interval, silently never archiving. Reject the attach rather than
            // serve traffic under a retention policy the store cannot honor.
            if !receipt_store.supports_retention() {
                return Err(KernelError::Internal(
                    "receipt store does not support retention but KernelConfig.retention_config \
                     is set; refusing to attach a store that cannot honor the configured \
                     retention policy"
                        .to_string(),
                ));
            }
            // Fail-closed: a tenant-scoped retention policy cannot be honored by a
            // prefix-watermark store (rotation archives a contiguous checkpointed
            // prefix of the whole log, not one tenant's rows), so its rotate call
            // fails closed and the worker would only log "tenant scope
            // unsupported" every interval and never archive. Reject the attach
            // rather than serve traffic under a policy the store cannot honor.
            if config.tenant_id.is_some() && !receipt_store.supports_tenant_scoped_retention() {
                return Err(KernelError::Internal(
                    "KernelConfig.retention_config sets a tenant scope but the receipt store does \
                     not support tenant-scoped retention; refusing to attach a store that cannot \
                     honor the configured retention policy"
                        .to_string(),
                ));
            }
            self.retention_maintenance =
                Some(crate::receipt_store::RetentionMaintenanceHandle::spawn(
                    Arc::clone(&receipt_store),
                    config,
                )?);
        }
        self.receipt_store = Some(receipt_store);
        Ok(())
    }

    pub fn set_payment_adapter(&mut self, payment_adapter: Box<dyn PaymentAdapter>) {
        self.payment_adapter = Some(payment_adapter);
    }

    /// Install the purchase-context verifier for delivery-committed
    /// finding reveals. Without one, every purchase-marked grant denies
    /// before dispatch.
    pub fn set_finding_purchase_verifier(
        &mut self,
        verifier: Arc<dyn crate::finding_purchase::FindingPurchaseVerifier>,
    ) {
        self.finding_purchase_verifier = Some(verifier);
    }

    /// Install no-charge finding-recovery verification and durable quota
    /// handling. Without one, every recovery-marked grant denies.
    pub fn set_finding_recovery_verifier(
        &mut self,
        verifier: Arc<dyn crate::finding_recovery::FindingRecoveryVerifier>,
    ) {
        self.finding_recovery_verifier = Some(verifier);
    }

    /// Install the portable status-proof verifier. Every purchase-marked
    /// reveal denies until this verifier is installed and then requires a
    /// fresh verified non-inclusion proof.
    pub fn set_finding_status_proof_verifier(
        &mut self,
        verifier: Arc<dyn crate::finding_purchase::FindingStatusProofVerifier>,
    ) {
        self.finding_status_proof_verifier = Some(verifier);
    }

    /// Pin the kernel authorities whose signed Finding delivery receipts may
    /// parent governed buyer-memory lineage. An empty set keeps that lineage
    /// path fail closed.
    pub fn set_finding_delivery_receipt_authorities(
        &mut self,
        authorities: Vec<chio_core::crypto::PublicKey>,
    ) {
        self.finding_delivery_receipt_authorities = authorities;
    }

    /// Pin the authority permitted to sign cognition-market pool
    /// allocations. Debit callers cannot override this trust root.
    #[cfg(feature = "finding-market")]
    pub fn set_finding_pool_allocation_authority(
        &mut self,
        authority: chio_core::crypto::PublicKey,
    ) -> Result<(), crate::finding_pool::FindingPoolLedgerError> {
        self.finding_pool_allocation_authority = Some(authority);
        Ok(())
    }

    pub fn set_price_oracle(&mut self, price_oracle: Box<dyn PriceOracle>) {
        self.price_oracle = Some(price_oracle);
    }

    pub fn set_attestation_trust_policy(
        &mut self,
        attestation_trust_policy: AttestationTrustPolicy,
    ) {
        self.attestation_trust_policy = Some(attestation_trust_policy);
    }

    /// Accept the default in-memory revocation store instead of requiring a
    /// durable one. A locally-run kernel with no durable or remote revocation
    /// backend keeps its revocation set in memory, so the durability gate would
    /// otherwise deny every dispatch. Opting in here relaxes the gate
    /// only while the store is genuinely ephemeral: installing a durable store
    /// (or a revocation view) satisfies the gate on its own regardless of this
    /// flag. Intended for local, interactive runtimes; deployments that must
    /// survive restart should wire a durable store instead of calling this.
    pub fn opt_in_ephemeral_revocation_store(&mut self) {
        self.config.allow_ephemeral_revocation_store = true;
    }

    pub fn set_revocation_store(&mut self, revocation_store: Box<dyn RevocationStore>) {
        self.set_revocation_store_handle(Arc::from(revocation_store));
    }

    pub fn set_revocation_store_handle(&mut self, revocation_store: Arc<dyn RevocationStore>) {
        self.revocation_store = revocation_store;
    }

    /// Install the fail-closed authority consulted for tenant-scoped issuance.
    pub fn set_capability_issuance_admission_authority(
        &mut self,
        authority: Arc<dyn CapabilityIssuanceAdmissionAuthority>,
    ) -> Result<(), KernelError> {
        authority.ensure_ready().map_err(|error| {
            KernelError::CapabilityIssuanceDenied(format!(
                "capability issuance admission authority is not ready: {error}"
            ))
        })?;
        self.capability_issuance_admission_authority = Some(authority);
        Ok(())
    }

    /// Install the trusted host authority used by session-backed tool calls.
    pub fn set_security_invocation_context_authority(
        &mut self,
        authority: Arc<dyn SecurityInvocationContextAuthority>,
    ) {
        self.security_invocation_context_authority = Some(authority);
    }

    pub fn set_budget_store(&mut self, budget_store: Box<dyn BudgetStore>) {
        self.set_budget_store_handle(Arc::from(budget_store));
    }

    pub fn set_budget_store_handle(&mut self, budget_store: Arc<dyn BudgetStore>) {
        self.budget_store = budget_store;
    }

    pub fn set_post_invocation_pipeline(
        &mut self,
        pipeline: crate::post_invocation::PostInvocationPipeline,
    ) {
        self.post_invocation_pipeline = pipeline;
    }

    pub fn add_post_invocation_hook(
        &mut self,
        hook: Box<dyn crate::post_invocation::PostInvocationHook>,
    ) {
        self.post_invocation_pipeline.add(hook);
    }

    /// Configure whether trusted security context and a final dispatch hook
    /// are mandatory before entering a tool connector.
    pub fn set_security_pre_dispatch_policy(&mut self, policy: SecurityPreDispatchPolicy) {
        self.security_pre_dispatch_policy = policy;
    }

    #[must_use]
    pub const fn security_pre_dispatch_policy(&self) -> SecurityPreDispatchPolicy {
        self.security_pre_dispatch_policy
    }

    pub fn set_security_pre_dispatch_hook(&mut self, hook: Arc<dyn SecurityPreDispatchHook>) {
        self.security_pre_dispatch_hook = Some(hook);
    }

    #[must_use]
    pub fn security_pre_dispatch_hook_name(&self) -> Option<&str> {
        self.security_pre_dispatch_hook
            .as_ref()
            .map(|hook| hook.name())
    }

    /// Install a settlement hook with its durable outcome store and retry policy.
    ///
    /// Before dispatch, the kernel requires a receipt store that can atomically
    /// seed pending settlement work within the configured receipt-append
    /// deadline. The store and runtime may be configured in either order;
    /// attaching an incompatible store fails without replacing the active one.
    ///
    /// The returned error must not be discarded: swallowing it leaves the kernel
    /// dispatching charges with settlement uninstalled.
    /// `docs/reference/KERNEL_EMBEDDING_GUIDE.md` lists the receipt-store
    /// capabilities this requires and the configuration failure modes.
    pub fn set_settlement_observer_runtime(
        &mut self,
        hook: Arc<dyn chio_settle::SettlementHook>,
        outcome_store: Arc<dyn chio_settle::SettlementOutcomeStore>,
        retry_policy: chio_settle::RetryPolicy,
        drain_trust: crate::SettlementDrainTrust,
    ) -> Result<(), KernelError> {
        let snapshot = self.authority_snapshot();
        if !snapshot
            .authorities()
            .slot_keys()
            .any(|(role, key)| role == AuthorityRole::Receipt && drain_trust.keys().contains(key))
        {
            return Err(crate::SettlementRuntimeConfigError::MissingCurrentReceiptKey.into());
        }
        let runtime = crate::settlement_routing::SettlementObserverRuntime::new(
            hook,
            outcome_store,
            retry_policy,
            drain_trust,
        )
        .map_err(crate::SettlementRuntimeConfigError::from)?;
        if let Some(receipt_store) = self.receipt_store.as_ref() {
            Self::validate_settlement_receipt_store(receipt_store.as_ref(), &runtime)?;
        }
        self.invalidate_idle_post_effect_evidence_worker()?;
        self.settlement_observer = Some(runtime);
        Ok(())
    }

    /// Install the kernel settlement ledger as the settlement hook.
    ///
    /// A host that configures a payment adapter calls this at startup and
    /// refuses to start when it fails. The ledger needs the configured receipt
    /// store to record settlement reconciliations and to pass the same
    /// validation as [`Self::set_settlement_observer_runtime`].
    pub fn install_settlement_ledger(
        &mut self,
        outcome_store: Arc<dyn chio_settle::SettlementOutcomeStore>,
        retry_policy: chio_settle::RetryPolicy,
        drain_trust: crate::SettlementDrainTrust,
    ) -> Result<(), KernelError> {
        let Some(receipt_store) = self.receipt_store.clone() else {
            return Err(crate::SettlementRuntimeConfigError::MissingReceiptStore.into());
        };
        if !receipt_store.supports_settlement_reconciliation() {
            return Err(crate::SettlementRuntimeConfigError::UnsupportedSettlementLedger.into());
        }
        let hook = Arc::new(crate::settlement_ledger::KernelSettlementLedgerHook::new(
            receipt_store,
        ));
        self.set_settlement_observer_runtime(hook, outcome_store, retry_policy, drain_trust)
    }

    fn validate_settlement_receipt_store(
        receipt_store: &dyn ReceiptStore,
        runtime: &crate::settlement_routing::SettlementObserverRuntime,
    ) -> Result<(), KernelError> {
        if receipt_store.atomic_receipt_projection()
            != crate::receipt_store::AtomicReceiptProjection::SettlementObservationV1
            || !receipt_store.supports_atomic_receipt_projection_with_timeout()
        {
            return Err(crate::SettlementRuntimeConfigError::UnsupportedAtomicProjection.into());
        }
        let Some(receipt_binding) = receipt_store.settlement_store_binding() else {
            return Err(crate::SettlementRuntimeConfigError::MissingStoreBinding.into());
        };
        if receipt_binding != runtime.store_binding() {
            return Err(crate::SettlementRuntimeConfigError::StoreBindingMismatch.into());
        }
        Ok(())
    }

    /// Return the active settlement hook without exposing routing internals.
    #[must_use]
    pub fn settlement_observer(&self) -> Option<Arc<dyn chio_settle::SettlementHook>> {
        self.settlement_observer
            .as_ref()
            .map(crate::settlement_routing::SettlementObserverRuntime::hook)
    }

    /// Observe a signed, stored receipt under the request's original Receipt
    /// slot. Rotation and the drain trust set cannot change that selection.
    /// The observer's status never feeds back into dispatch.
    #[must_use]
    pub(super) fn run_settlement_observer(
        &self,
        original: &KernelAuthoritySnapshot,
        receipt: &chio_core::receipt::body::ChioReceipt,
        idempotency_key: &chio_settle::SettlementIdempotencyKey,
    ) -> settlement_observer::SettlementObserverStatus {
        // An absent slot gives the verifier no trusted signer.
        let pins = original
            .authorities()
            .slot_keys()
            .find_map(|(role, key)| {
                (role == AuthorityRole::Receipt).then_some(std::slice::from_ref(key))
            })
            .unwrap_or(&[]);
        settlement_observer::run_observer(
            self.settlement_observer
                .as_ref()
                .map(crate::settlement_routing::SettlementObserverRuntime::hook_ref),
            receipt,
            pins,
            idempotency_key,
        )
    }

    /// Install a memory-provenance chain.
    ///
    /// Once installed, every governed `MemoryWrite`-shaped tool call
    /// appends an entry to the chain after the allow receipt is
    /// signed. A chain-store failure on that path is fatal: the call
    /// surfaces `KernelError::Internal(...)` so operators can detect
    /// and repair the drift rather than silently shipping a write
    /// without provenance evidence.
    ///
    /// Every `MemoryRead`-shaped tool call looks the entry up by
    /// `(store, key)` and attaches the result to the receipt as
    /// `memory_provenance` evidence metadata. Reads with no chain
    /// entry or with a tampered chain surface as
    /// [`crate::memory_provenance::ProvenanceVerification::Unverified`]
    /// so the receipt unambiguously records the gap.
    pub fn set_memory_provenance_store(
        &mut self,
        store: Arc<dyn crate::memory_provenance::MemoryProvenanceStore>,
    ) {
        self.memory_provenance = Some(store);
    }

    /// Return a clone of the active memory-provenance store handle,
    /// or `None` when no provenance chain has been installed.
    ///
    /// Useful for integration tests that want to assert on the chain
    /// state directly after driving `evaluate_tool_call`.
    #[must_use]
    pub fn memory_provenance_store(
        &self,
    ) -> Option<Arc<dyn crate::memory_provenance::MemoryProvenanceStore>> {
        self.memory_provenance.as_ref().map(Arc::clone)
    }

    /// Install a set of [`chio_federation::trust_establishment::FederationPeer`]s
    /// this kernel trusts for bilateral co-signing. Overwrites any
    /// previously declared set. Callers typically obtain these peers
    /// from [`chio_federation::trust_establishment::KernelTrustExchange::accept_envelope`]
    /// after a successful mTLS handshake.
    ///
    /// Builder-style so deployments can chain `.with_federation_peers(...)`
    /// onto `ChioKernel::new(config)`.
    #[must_use]
    pub fn with_federation_peers(
        self,
        peers: Vec<chio_federation::trust_establishment::FederationPeer>,
    ) -> Self {
        let mut next = HashMap::new();
        for peer in peers {
            next.insert(peer.kernel_id.clone(), peer);
        }
        self.federation_peers.store(Arc::new(next));
        self
    }

    /// Replace all scope roots in one authority publication. The
    /// last entry for an issuer wins. Prefer KernelConfig for initial roots.
    pub fn with_capability_trust_roots(
        self,
        roots: Vec<(chio_core::PublicKey, ScopeHash)>,
    ) -> Result<Self, KernelBuildError> {
        let original = self.authority_snapshot();
        let roots = roots
            .into_iter()
            .map(|(issuer, root)| (issuer.id(), root))
            .collect();
        publish_roots(&self.authorities, &original, &roots)?;
        Ok(self)
    }

    /// Update one current issuer's scope root and return its previous value.
    /// If another publication wins, return Stale without applying this update
    /// to the newer issuer policy.
    pub fn set_capability_trust_root(
        &self,
        issuer: chio_core::PublicKey,
        root: ScopeHash,
    ) -> Result<Option<ScopeHash>, KernelBuildError> {
        let original = self.authority_snapshot();
        let mut roots = original.capability_trust_roots().clone();
        let previous = roots.insert(issuer.id(), root);
        publish_roots(&self.authorities, &original, &roots)?;
        Ok(previous)
    }

    pub(crate) fn capability_negotiation_for_remote(
        &self,
        remote_kernel_id: Option<&str>,
        now: u64,
    ) -> Result<chio_core::capability::features::CapabilityNegotiation, String> {
        if let Some(remote) = remote_kernel_id {
            if let Some(peer) = self.federation_peer(remote, now) {
                return Ok(peer.capabilities);
            }
            return Err(format!(
                "no fresh federation peer negotiation profile pinned for remote kernel {remote}"
            ));
        }
        let mut local = chio_core::capability::features::CapabilityNegotiation::t1_default();
        local.features.insert(
            chio_core::capability::features::GOVERNED_ACTIVE_RESPONSE_PLAN.to_string(),
            self.governed_active_response_plans_enabled,
        );
        local.features.insert(
            chio_core::capability::features::AGGREGATE_INVOCATION_BUDGET.to_string(),
            true,
        );
        local.features.insert(
            chio_core::capability::features::CUMULATIVE_APPROVAL_BUDGET.to_string(),
            true,
        );
        Ok(local)
    }

    /// Install the bilateral cosigner responsible for
    /// contacting a peer kernel to obtain a co-signature. Production
    /// deployments plug in an mTLS-backed RPC client; tests can use
    /// [`chio_federation::bilateral::InProcessCoSigner`].
    pub fn set_federation_cosigner(
        &mut self,
        cosigner: Arc<dyn chio_federation::bilateral::BilateralCoSigningProtocol>,
    ) {
        self.federation_cosigner = Some(cosigner);
    }

    /// Install a durable [`crate::federation_artifact_store::FederationArtifactStore`]
    /// for bilateral co-sign artifacts.
    ///
    /// When set, [`Self::apply_federation_cosign`] writes each `DsseEnvelope`
    /// through to the store BEFORE inserting it into the bounded in-memory
    /// cache, and [`Self::federation_dsse_envelope`] falls back to the store on a
    /// cache miss.
    /// This closes the evidence-loss window where a federated deployment
    /// producing more than `federation_cache_capacity` receipts would drop
    /// evicted co-sign artifacts while the durable receipt store keeps only the
    /// base receipt. Without a store installed, evicted co-sign artifacts are
    /// lossy by policy (the bounded cache drops oldest at capacity).
    ///
    /// A deployment requiring durable bilateral evidence installs a
    /// database-backed impl; the bundled
    /// [`crate::federation_artifact_store::InMemoryFederationArtifactStore`] is a
    /// capped, idle-swept reference impl and test double.
    pub fn set_federation_artifact_store(
        &mut self,
        store: Arc<dyn crate::federation_artifact_store::FederationArtifactStore>,
    ) {
        self.federation_artifact_store = Some(store);
    }

    /// Advertise this kernel's stable identifier as seen by
    /// remote federation peers. An unset identifier is derived from the
    /// request's Receipt key ID.
    pub fn set_federation_local_kernel_id(&self, kernel_id: impl Into<String>) {
        self.federation_local_kernel_id
            .store(Arc::new(Some(kernel_id.into())));
    }

    /// Resolve the active federation peer for
    /// `remote_kernel_id`, refusing stale pins fail-closed.
    pub fn federation_peer(
        &self,
        remote_kernel_id: &str,
        now: u64,
    ) -> Option<chio_federation::trust_establishment::FederationPeer> {
        let peers = self.federation_peers.load();
        let peer = peers.get(remote_kernel_id)?.clone();
        if peer.is_fresh(now) {
            Some(peer)
        } else {
            None
        }
    }

    /// Look up the bilateral DSSE envelope by the underlying
    /// [`chio_core::receipt::body::ChioReceipt`] id. Returns `None` when the
    /// receipt did not cross a federation boundary or when the co-signing
    /// hook has not yet produced an envelope for it.
    pub fn federation_dsse_envelope(
        &self,
        receipt_id: &str,
    ) -> Option<chio_federation::bilateral_dsse::DsseEnvelope> {
        let now = self.trusted_now_millis().ok()?.as_secs();
        {
            let mut cache = match self.federation_dsse_envelopes.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(hit) = cache.get(&receipt_id.to_string(), now) {
                return Some(hit.clone());
            }
        }
        self.federation_artifact_store.as_ref().and_then(|store| {
            // A store READ error is not an admission gate (writes fail closed via
            // `?` elsewhere), but collapsing Err to None silently makes a transient
            // read failure indistinguishable from an absent artifact. Log it so the
            // read-through fallback is observable.
            match store.get_dsse(receipt_id) {
                Ok(hit) => hit,
                Err(error) => {
                    debug!(
                        receipt_id = %receipt_id,
                        reason = %redacted!(&error.to_string()),
                        "federation artifact-store DSSE read failed; treating as absent"
                    );
                    None
                }
            }
        })
    }

    /// The local kernel identifier for a new runtime admission.
    pub fn federation_local_kernel_id(&self) -> String {
        let snapshot = self.authority_snapshot();
        self.federation_id_for_receipt(snapshot.authorities().federation_receipt_key())
    }

    pub(super) fn federation_id_for_receipt(&self, receipt: &chio_core::PublicKey) -> String {
        if let Some(id) = self.federation_local_kernel_id.load_full().as_ref() {
            return id.clone();
        }
        format!("kernel:{}", receipt.id().to_hex())
    }

    /// Post-sign hook. Invoked immediately after
    /// [`Self::build_and_sign_receipt`] so the local (tool-host)
    /// signature has already landed in the `ChioReceipt`. When
    /// `federated_origin_kernel_id` is set and the admission-time peer
    /// snapshot is available, this dispatches the receipt to the
    /// cosigner, assembles the bilateral DSSE envelope, and stashes it for
    /// retrieval via [`Self::federation_dsse_envelope`].
    ///
    /// Fail-closed: any error from the admitted peer snapshot, verified
    /// treaty material, or cosigner is
    /// surfaced as a [`KernelError::Internal`] so operators see the
    /// federation drift rather than silently shipping a receipt without
    /// the remote signature. Non-federated requests (`None` origin) are a
    /// no-op.
    pub(super) fn apply_federation_cosign(
        &self,
        authority: federation::FederationAuthority<'_>,
        request: &crate::runtime::ToolCallRequest,
        receipt: &chio_core::receipt::body::ChioReceipt,
        admission: Option<&ReceiptFederationAdmission>,
    ) -> Result<(), KernelError> {
        let Some(origin_kernel_id) = request.federated_origin_kernel_id.as_ref() else {
            return Ok(());
        };
        let Some(cosigner) = self.federation_cosigner.as_ref() else {
            return Err(KernelError::Internal(format!(
                "federation cosigner missing for request {request_id} bound to origin kernel {origin_kernel_id}",
                request_id = request.request_id,
            )));
        };
        let admission = admission.ok_or_else(|| {
            KernelError::Internal(format!(
                "federation admission snapshot missing for origin kernel {origin_kernel_id}"
            ))
        })?;
        if admission.remote_kernel_id.as_deref() != Some(origin_kernel_id.as_str()) {
            return Err(KernelError::Internal(format!(
                "federation admission snapshot does not match origin kernel {origin_kernel_id}"
            )));
        }
        let peer = admission.peer.as_ref().ok_or_else(|| {
            KernelError::Internal(format!(
                "federation admission snapshot has no admitted peer for origin kernel {origin_kernel_id}"
            ))
        })?;

        if peer.kernel_id != *origin_kernel_id {
            return Err(KernelError::Internal(
                "federation peer changed at delivery".into(),
            ));
        }
        let treaty_material = match admission.verified_treaty_material.as_ref() {
            Some(material) => material,
            None => {
                // A federated request rejected before runtime treaty admission
                // ran (capability verification, time bounds, revocation, subject
                // binding) never produced the bilateral treaty material the
                // co-sign path binds, and dispatched no cross-org outcome to
                // co-sign. Record such a deny single-signed, with no DSSE
                // artifact, matching the pre-dispatch denial contract in
                // federated_request_without_receipt_store_denies_before_dispatch_or_cosign.
                // An allowed federated outcome always carries treaty material, so
                // any non-deny receipt still fails closed here.
                if matches!(
                    receipt.decision,
                    Some(chio_core::receipt::decision::Decision::Deny { .. })
                ) {
                    return Ok(());
                }
                return Err(KernelError::Internal(
                    "federation runtime treaty material missing; refusing treaty-bound DSSE"
                        .to_string(),
                ));
            }
        };
        let keys = authority.keys(peer)?;
        let local_kernel_id = self.federation_id_for_receipt(keys.receipt);
        treaty_material.validate_cosign_participants(
            origin_kernel_id,
            keys.remote,
            &local_kernel_id,
            keys.local,
        )?;
        let extensions = treaty_material.extensions_for_receipt(request, receipt)?;
        let timestamp_unix_ms = self.trusted_now_millis()?.get();
        let active = self.authority_snapshot();
        let host = authority.signing_keys(&active, peer)?;
        let dsse_envelope =
            chio_federation::bilateral_dsse::sign_chio_bilateral_dsse_envelope_with_cosigner(
                receipt,
                keys.remote,
                host,
                origin_kernel_id,
                &local_kernel_id,
                &request.tool_name,
                timestamp_unix_ms,
                extensions,
                cosigner.as_ref(),
            )
            .map_err(|e| KernelError::Internal(format!("bilateral co-sign failed: {e}")))?;
        // A remote callback can race a reload. Do not publish its output
        // under a replacement local slot or a reassigned peer.

        // Write through to the artifact store (if one is installed via
        // set_federation_artifact_store) BEFORE the bounded cache. An entry
        // evicted from the cache is only guaranteed resolvable when the store
        // DURABLY retains it: a bounded in-memory store can evict the same id the
        // cache did, so only a store that reports itself durable suppresses the
        // evidence-loss signal below.
        let durable_store_installed = self
            .federation_artifact_store
            .as_ref()
            .is_some_and(|store| store.is_durable());
        if let Some(store) = self.federation_artifact_store.as_ref() {
            authority.require_current()?;
            keys.require_selection(&self.authority_snapshot(), peer)?;
            store.put_dsse(&receipt.id, &dsse_envelope)?;
        }
        let now = self.read_authority_time()?.as_secs();
        authority.require_current()?;
        keys.require_selection(&self.authority_snapshot(), peer)?;
        {
            let mut cache = match self.federation_dsse_envelopes.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            // An evicted entry survives only through a durable store. Without one
            // the drop is lossy by policy (bounded drop-oldest); log it so the
            // evidence loss is explicit for operators.
            if cache
                .insert(receipt.id.clone(), dsse_envelope, now)
                .is_some()
                && !durable_store_installed
            {
                debug!(
                    request_id = %request.request_id,
                    "dropping an evicted co-sign DSSE envelope: bounded federation cache is full and no durable FederationArtifactStore is installed"
                );
            }
        }
        Ok(())
    }

    /// Engage the process-local host latch.
    ///
    /// After this call, every `evaluate_tool_call*` path of every kernel bound
    /// to the same stop heads returns a signed deny receipt with reason
    /// `"kernel emergency stop active"` before touching capability validation
    /// or the guard pipeline. The kernel remains running so orchestrators and
    /// health probes see a live process; it is inert. The latch is published
    /// before authority time is read, so it holds even if time acquisition
    /// fails; the returned clock error reports missing timing metadata, and
    /// `emergency_stopped_since()` then returns `None`. Clock recovery never
    /// resumes execution; only `emergency_resume()` clears the latch.
    ///
    /// The latch is not durable and a restart clears it. Trusted host code
    /// uses it for component failure. Operator stops that must survive a
    /// restart go through [`Self::stop_control`].
    pub fn emergency_stop(&self, reason: &str) -> Result<(), KernelError> {
        let heads = self.stop_control.heads();
        heads.latch_host(reason);
        let now = self.read_authority_time()?.as_secs();
        heads.record_host_latch_time(now);

        warn!(
            reason = %redacted!(reason),
            timestamp = now,
            "emergency stop engaged -- all evaluations will be denied"
        );
        Ok(())
    }

    /// Release the host latch. A durable operator stop stays in force.
    ///
    /// Capabilities that naturally expired while the kernel was stopped
    /// remain expired; the kill switch does not retroactively grant anything.
    pub fn emergency_resume(&self) -> Result<(), KernelError> {
        self.stop_control.heads().release_host_latch();
        warn!("emergency host latch released");
        Ok(())
    }

    /// Return `true` when the host latch or any stop head stops execution.
    #[must_use]
    pub fn is_emergency_stopped(&self) -> bool {
        self.stop_control.heads().is_stopped()
    }

    /// Operator stop control shared with every kernel bound to the same store.
    #[must_use]
    pub fn stop_control(&self) -> &crate::stop::StopControl {
        &self.stop_control
    }

    /// Bind this kernel to the stop control its host shares. Bind before
    /// startup reconciliation so the sweep observes the loaded heads.
    pub fn set_stop_control(&mut self, control: crate::stop::StopControl) {
        self.stop_control = control;
    }

    /// Return `true` when the RSS soft-ceiling sampler has flagged that process
    /// RSS crossed `memory_budget.rss_soft_limit_bytes`. A single relaxed atomic
    /// load on the admission fast path.
    #[must_use]
    pub fn is_rss_shedding(&self) -> bool {
        self.rss_shed.load(Ordering::Relaxed)
    }

    /// Enumerate each long-lived bounded structure's telemetry label and its
    /// current live entry count. This is the registry the size-metric convention
    /// and the soak harness read; adding a
    /// new long-lived collection without a gauge here fails the registry test.
    #[must_use]
    pub fn bounded_structure_gauges(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("receipt_mirror", self.receipt_mirror_gauge.get()),
            (
                "child_receipt_mirror",
                self.child_receipt_mirror_gauge.get(),
            ),
            (
                "federation_dsse_envelopes",
                self.federation_dsse_envelopes_gauge.get(),
            ),
        ]
    }

    #[cfg(test)]
    pub(crate) fn set_rss_shed_for_test(&self, on: bool) {
        self.rss_shed.store(on, Ordering::Relaxed);
    }

    /// Return the unix timestamp (seconds) at which the host latch engaged,
    /// or `None` when it is released or trusted timing metadata is
    /// unavailable. Use `is_emergency_stopped()` to inspect the stop.
    #[must_use]
    pub fn emergency_stopped_since(&self) -> Option<u64> {
        self.stop_control.heads().host_latched_since()
    }

    /// Return the reason for the current host latch, or `None` when it is
    /// released.
    #[must_use]
    pub fn emergency_stop_reason(&self) -> Option<String> {
        self.stop_control.heads().host_reason()
    }

    pub fn requires_web3_evidence(&self) -> bool {
        self.config.require_web3_evidence
    }

    pub fn validate_web3_evidence_prerequisites(&self) -> Result<(), KernelError> {
        if !self.requires_web3_evidence() {
            return Ok(());
        }

        let Some(supports_kernel_signed_checkpoints) =
            self.with_receipt_store(|store| Ok(store.supports_kernel_signed_checkpoints()))?
        else {
            return Err(KernelError::Web3EvidenceUnavailable(
                "web3-enabled deployments require a durable receipt store".to_string(),
            ));
        };

        if self.checkpoint_batch_size == 0 {
            return Err(KernelError::Web3EvidenceUnavailable(
                "web3-enabled deployments require checkpoint_batch_size > 0".to_string(),
            ));
        }

        if !supports_kernel_signed_checkpoints {
            return Err(KernelError::Web3EvidenceUnavailable(
                "web3-enabled deployments require local receipt persistence with kernel-signed checkpoint support; append-only remote receipt mirrors are unsupported".to_string(),
            ));
        }

        Ok(())
    }

    /// Register a policy guard. Guards are evaluated in registration order.
    /// If any guard denies, the request is denied.
    pub fn add_guard(&mut self, guard: Box<dyn Guard>) {
        // `Box<dyn Guard>` converts directly to `Arc<dyn Guard>`, and
        // `Vec<Arc<dyn Guard>>` is `Clone`, so `make_mut` copies-on-write only
        // while guards are still being registered (the kernel is single-owner
        // at that point).
        std::sync::Arc::make_mut(&mut self.guards).push(std::sync::Arc::from(guard));
    }

    /// Install a product-specific runtime admission hook. The hook runs after
    /// core authorization checks and guards, but before tool dispatch.
    pub fn set_runtime_admission_hook(&mut self, hook: Arc<dyn RuntimeAdmissionHook>) {
        self.runtime_admission_hook = Some(hook);
    }

    /// Require verified swarm authority for every tool call on this kernel.
    ///
    /// This is a monotonic deployment policy, not a caller-controlled request
    /// option. Missing context, a missing hook, or a hook without swarm support
    /// denies dispatch. Install a swarm-verifying runtime hook before serving.
    /// Replacing the hook cannot disable this requirement.
    pub fn require_swarm_admission(&mut self) {
        self.swarm_admission_required = true;
    }

    /// Whether this kernel requires swarm admission for every tool call.
    #[must_use]
    pub fn swarm_admission_required(&self) -> bool {
        self.swarm_admission_required
    }

    /// Set the maximum pre-dispatch wait for runtime-admission readiness.
    /// Values must be whole milliseconds, nonzero, and fit the monotonic clock.
    pub fn set_runtime_admission_readiness_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<(), KernelError> {
        let timeout_ms = u64::try_from(timeout.as_millis()).map_err(|_| {
            KernelError::InvalidConstraint(
                "runtime admission readiness timeout exceeds u64 milliseconds".to_string(),
            )
        })?;
        if timeout_ms == 0 {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout must be at least one millisecond".to_string(),
            ));
        }
        let aligned_timeout = Duration::from_millis(timeout_ms);
        if aligned_timeout != timeout {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout must use whole milliseconds".to_string(),
            ));
        }
        if Instant::now().checked_add(aligned_timeout).is_none() {
            return Err(KernelError::InvalidConstraint(
                "runtime admission readiness timeout exceeds the monotonic clock range".to_string(),
            ));
        }
        self.runtime_admission_readiness_timeout = aligned_timeout;
        Ok(())
    }

    /// Install the sole trusted parser and verifier for opaque supplemental
    /// authorization artifacts.
    pub fn set_supplemental_quota_verifier(
        &mut self,
        verifier: Arc<dyn crate::supplemental_quota::SupplementalQuotaVerifier>,
        binding: crate::supplemental_quota::SupplementalQuotaVerifierBinding,
    ) -> Result<(), crate::supplemental_quota::SupplementalQuotaError> {
        if self
            .supplemental_admission_participant
            .as_ref()
            .is_some_and(|participant| !participant.binding.matches_verifier(&binding))
        {
            return Err(
                crate::supplemental_quota::SupplementalQuotaError::ContextMismatch(
                    "supplemental participant verifier selection",
                ),
            );
        }
        self.supplemental_quota_verifier = Some(
            crate::supplemental_quota::SupplementalQuotaVerifierRuntime::new(verifier, binding)?,
        );
        Ok(())
    }

    /// Remove the product-specific runtime admission hook.
    pub fn clear_runtime_admission_hook(&mut self) {
        self.runtime_admission_hook = None;
    }

    /// Install the replay store used to reserve single-use governed approvals.
    ///
    /// A bounded process-scoped store is installed by default. Hosts that must
    /// preserve replay protection across restart should replace it with a
    /// durable implementation before accepting governed requests.
    pub fn set_governed_approval_replay_store(
        &mut self,
        store: Box<dyn crate::governed_approval_replay::GovernedApprovalReplayStore>,
    ) {
        self.approval_replay_store = Some(store);
    }

    /// Install an observer for implementation-trace evidence.
    pub fn set_runtime_trace_observer(&mut self, observer: Arc<dyn RuntimeTraceObserver>) {
        self.runtime_trace_sequence = Arc::new(AtomicU64::new(0));
        self.runtime_trace_observer = Some(observer);
    }

    /// Register a tool server connection. This withdraws any recovery
    /// registration of the same server id.
    pub fn register_tool_server(&mut self, connection: Box<dyn ToolServerConnection>) {
        let id = connection.server_id().to_owned();
        info!(server_id = %id, "registering tool server");
        self.recovery_tool_servers.remove(&id);
        self.tool_servers.insert(id, Arc::from(connection));
    }

    /// Register a recovery-capable tool server. The one connection both
    /// dispatches the server's tools and reports its recovery effect contract.
    pub fn register_recovery_tool_server<C>(&mut self, connection: C)
    where
        C: crate::recovery::RecoveryToolServerConnection + 'static,
    {
        let connection = Arc::new(connection);
        let id = connection.server_id().to_owned();
        info!(server_id = %id, "registering recovery tool server");
        let dispatch: Arc<dyn ToolServerConnection> = connection.clone();
        self.tool_servers.insert(id.clone(), dispatch);
        self.recovery_tool_servers.insert(id, connection);
    }

    /// The recovery connection of `server_id`, only while it is the exact
    /// connection the kernel currently dispatches for that id.
    pub(in crate::kernel) fn registered_recovery_tool_server(
        &self,
        server_id: &str,
    ) -> Option<Arc<dyn crate::recovery::RecoveryToolServerConnection>> {
        let recovery = self.recovery_tool_servers.get(server_id)?;
        let current = self.tool_servers.get(server_id)?;
        std::ptr::addr_eq(Arc::as_ptr(current), Arc::as_ptr(recovery)).then(|| Arc::clone(recovery))
    }

    /// Register a resource provider.
    pub fn register_resource_provider(&mut self, provider: Box<dyn ResourceProvider>) {
        info!("registering resource provider");
        self.resource_providers.push(provider);
    }

    /// Register a prompt provider.
    pub fn register_prompt_provider(&mut self, provider: Box<dyn PromptProvider>) {
        info!("registering prompt provider");
        self.prompt_providers.push(provider);
    }
}
