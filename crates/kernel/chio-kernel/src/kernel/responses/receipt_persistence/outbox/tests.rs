use super::*;
use crate::kernel::authorities::{
    publication::acquire_original_use, AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec,
};
use crate::receipt_store::{OpeningReadScope, OpeningState, OpeningStatus};
use crate::{
    ReceiptFlushReport, ReceiptStoreError, RetainedReceiptCommitment, RuntimeTraceObserver,
};
use chio_core_types::crypto::{sha256_hex, KeySet, Keypair, RoleKeyResolver, RoleSigner};
use chio_settle::{
    RetryPolicy, SettlementAttemptClaim, SettlementHook, SettlementHookError,
    SettlementIdempotencyKey, SettlementObservation, SettlementOutcome, SettlementOutcomeStore,
    SettlementRoute, SettlementRouteError, SettlementRoutingInput, SettlementStoreBinding,
};
use std::sync::Mutex;
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const RECEIPT_SEED: u8 = 41;

fn kernel(ephemeral: bool) -> TestResult<ChioKernel> {
    kernel_with_capacity(
        ephemeral,
        crate::MemoryBudgetConfig::defaults().receipt_mirror_capacity,
    )
}

fn kernel_with_capacity(ephemeral: bool, capacity: usize) -> TestResult<ChioKernel> {
    let mut memory_budget = crate::MemoryBudgetConfig::defaults();
    memory_budget.receipt_mirror_capacity = capacity;
    let signer = |role, byte| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[byte; 32])));
    let slots = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: signer(AuthorityRole::Receipt, RECEIPT_SEED),
            dispatch: signer(AuthorityRole::Dispatch, 42),
            capability: signer(AuthorityRole::Capability, 43),
            checkpoint: None,
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Local,
    )?;
    Ok(ChioKernel::new(KernelConfig {
        authorities: Arc::new(slots),
        verify_only_keys: std::collections::BTreeMap::from([(
            AuthorityRole::Receipt,
            KeySet::from_untrusted_keys([Keypair::from_seed(&[44; 32]).public_key()])?,
        )]),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 5,
        policy_hash: sha256_hex(b"outbox"),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: ephemeral,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: 0,
        retention_config: None,
        memory_budget,
        deadlines: crate::HotPathDeadlineConfig::default(),
    })?)
}

fn signed(seed: u8) -> TestResult<ChioReceipt> {
    let pair = Keypair::from_seed(&[seed; 32]);
    let action = ToolCallAction::from_parameters(serde_json::json!({"attempt": 1}))?;
    let body = ChioReceiptBody {
        id: "outbox".into(),
        timestamp: 42,
        capability_id: "cap".into(),
        tool_server: "server".into(),
        tool_name: "tool".into(),
        content_hash: action.parameter_hash.clone(),
        action,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        policy_hash: sha256_hex(b"outbox"),
        evidence: Vec::new(),
        metadata: None,
        trust_level: Default::default(),
        tenant_id: None,
        signer: pair.public_key().id(),
        subject: None,
    };
    Ok(ChioReceipt::sign(
        body,
        &RoleSigner::new(AuthorityRole::Receipt, Arc::new(pair)),
    )?)
}

#[derive(Default)]
struct State {
    row: Option<ChioReceipt>,
    commitment: Option<RetainedReceiptCommitment>,
    append_count: usize,
    row_reads: usize,
    commitment_reads: usize,
    lease: bool,
    trace_count: usize,
    publisher: std::sync::Weak<ChioKernel>,
    trace_unlocked: bool,
    pending: Option<PendingSettlementObservation>,
    deliveries: Vec<&'static str>,
    lose_ack: bool,
    flush_fails: bool,
    hide_row: bool,
    substitute: Option<ChioReceipt>,
}

#[derive(Default)]
struct Store(Mutex<State>);

impl RuntimeTraceObserver for Store {
    fn observe(&self, event: RuntimeTraceEvent) {
        if let RuntimeTraceEvent::ReceiptAppended { .. } = event {
            let mut state = self.0.lock().unwrap();
            state.trace_count += 1;
            if let Some(kernel) = state.publisher.upgrade() {
                state.trace_unlocked = kernel.lock_receipt_publication(true).is_ok();
            }
            state.deliveries.push("trace");
        }
    }
}

impl ReceiptStore for Store {
    fn opening_status(&self, _: &str) -> Result<OpeningStatus, ReceiptStoreError> {
        Ok(OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _: &str,
        _: &OpeningReadScope,
    ) -> Result<OpeningState, ReceiptStoreError> {
        Ok(OpeningState::Unknown)
    }
    fn erase_openings(&self, _: &str, _: u64) -> Result<(), ReceiptStoreError> {
        Err(ReceiptStoreError::Unsupported("no openings".into()))
    }
    fn append_child_receipt(
        &self,
        _: &crate::ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        unreachable!("no child publication")
    }
    fn flush_receipt_writes(&self) -> Result<ReceiptFlushReport, ReceiptStoreError> {
        if self.0.lock().unwrap().flush_fails {
            return Err(ReceiptStoreError::Conflict(
                "writer still owns prior append".into(),
            ));
        }
        Ok(ReceiptFlushReport::default())
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.append(receipt, None)
    }
    fn settlement_store_binding(&self) -> Option<SettlementStoreBinding> {
        Some(BINDING)
    }
    fn atomic_receipt_projection(&self) -> crate::receipt_store::AtomicReceiptProjection {
        crate::receipt_store::AtomicReceiptProjection::SettlementObservationV1
    }
    fn supports_atomic_receipt_projection_with_timeout(&self) -> bool {
        true
    }
    fn append_chio_receipt_with_pending_observation_and_timeout(
        &self,
        receipt: &ChioReceipt,
        pending: &PendingSettlementObservation,
        budget: Duration,
    ) -> Result<Option<u64>, ReceiptStoreError> {
        assert!(!budget.is_zero());
        self.append(receipt, Some(*pending))?;
        Ok(Some(1))
    }
    fn load_retained_chio_receipt(
        &self,
        _: &str,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        let mut state = self.0.lock().unwrap();
        state.row_reads += 1;
        Ok(if state.hide_row {
            None
        } else {
            state
                .row
                .as_ref()
                .map(|row| state.substitute.as_ref().unwrap_or(row).clone())
        })
    }
    fn load_retained_chio_receipt_commitment(
        &self,
        _: &str,
    ) -> Result<Option<RetainedReceiptCommitment>, ReceiptStoreError> {
        let mut state = self.0.lock().unwrap();
        state.commitment_reads += 1;
        Ok(state.commitment.clone())
    }
}

fn durable() -> TestResult<(ChioKernel, Arc<Store>)> {
    let mut kernel = kernel(false)?;
    let store = Arc::new(Store::default());
    kernel.set_receipt_store_handle(store.clone())?;
    Ok((kernel, store))
}

fn publish(kernel: &ChioKernel, receipt: &ChioReceipt) -> Result<(), KernelError> {
    publish_checked(kernel, receipt, &mut || Ok(()))
}

fn publish_checked(
    kernel: &ChioKernel,
    receipt: &ChioReceipt,
    check: &mut dyn FnMut() -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    let original = kernel.authority_snapshot();
    let _permit = acquire_original_use(&original).ok_or_else(conflict)?;
    kernel.record_terminal_outbox_receipt(&original, receipt, check)
}

#[test]
fn same_keys_from_another_install_and_invalid_signatures_never_reach_append() -> TestResult {
    let (installed, store) = durable()?;
    let foreign = kernel(false)?.authority_snapshot();
    let _permit = acquire_original_use(&foreign).ok_or("missing permit")?;
    let mut receipt = signed(RECEIPT_SEED)?;
    assert!(installed
        .record_terminal_outbox_receipt(&foreign, &receipt, &mut || Ok(()))
        .is_err());
    let retired = signed(44)?;
    let historical = installed
        .authority_snapshot()
        .resolve(AuthorityRole::Receipt, &retired.signer)
        .ok_or("verify-only Receipt key missing")?;
    assert!(retired.verify_signature(&historical)?);
    assert!(publish(&installed, &retired).is_err());
    receipt.signature = retired.signature;
    assert!(publish(&installed, &receipt).is_err());
    assert_eq!(store.0.lock().unwrap().append_count, 0);
    Ok(())
}

#[test]
fn lost_ack_requires_barrier_and_exact_committed_envelope_without_republication() -> TestResult {
    let (kernel, store) = durable()?;
    let receipt = signed(RECEIPT_SEED)?;
    store.0.lock().unwrap().lose_ack = true;
    assert!(matches!(publish(&kernel, &receipt),
        Err(KernelError::ReceiptAppendOutcomeUnknown { receipt_id, .. }) if receipt_id == receipt.id));
    store.0.lock().unwrap().flush_fails = true;
    assert!(publish(&kernel, &receipt).is_err());
    store.0.lock().unwrap().flush_fails = false;
    let original = store
        .0
        .lock()
        .unwrap()
        .commitment
        .take()
        .ok_or("missing commitment")?;
    assert!(publish(&kernel, &receipt).is_err());
    let mut changed = original.clone();
    changed.receipt_sha256 = sha256_hex(b"other envelope");
    store.0.lock().unwrap().commitment = Some(changed);
    assert!(publish(&kernel, &receipt).is_err());
    let mut changed = original.clone();
    changed.kernel_key = Keypair::from_seed(&[44; 32]).public_key();
    store.0.lock().unwrap().commitment = Some(changed);
    assert!(publish(&kernel, &receipt).is_err());
    store.0.lock().unwrap().commitment = Some(original);
    publish(&kernel, &receipt)?;
    assert!(publish(&kernel, &signed(RECEIPT_SEED)?).is_err());
    assert_eq!(store.0.lock().unwrap().append_count, 1);
    assert!(kernel.receipt_log().is_empty());
    Ok(())
}

#[test]
fn absent_or_signature_substituted_readback_prevents_projection_even_after_ack() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    let substitute = signed(RECEIPT_SEED)?;
    let pin = Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key();
    assert!(substitute.verify_signature(&pin)?);
    assert_eq!(receipt.id, substitute.id);
    assert_eq!(
        chio_core::receipt::receipt_body_ref(&receipt)?,
        chio_core::receipt::receipt_body_ref(&substitute)?
    );
    assert_ne!(receipt.signature, substitute.signature);
    for hide in [false, true] {
        let (mut kernel, store) = durable()?;
        kernel.set_runtime_trace_observer(store.clone());
        store.0.lock().unwrap().hide_row = hide;
        if !hide {
            store.0.lock().unwrap().substitute = Some(substitute.clone());
        }
        assert!(publish(&kernel, &receipt).is_err());
        assert!(publish(&kernel, &receipt).is_err());
        let state = store.0.lock().unwrap();
        assert_eq!((state.append_count, state.trace_count), (1, 0));
        assert!(kernel.receipt_log().is_empty());
    }
    Ok(())
}

#[test]
fn exact_replay_does_not_repeat_or_assume_trace_delivery() -> TestResult {
    for trace in [false, true] {
        let (mut kernel, store) = durable()?;
        if trace {
            kernel.set_runtime_trace_observer(store.clone());
        }
        let kernel = Arc::new(kernel);
        store.0.lock().unwrap().publisher = Arc::downgrade(&kernel);
        let receipt = signed(RECEIPT_SEED)?;
        publish(&kernel, &receipt)?;
        assert_eq!(publish(&kernel, &receipt).is_err(), trace);
        assert_eq!(kernel.receipt_log().len(), 1);
        let state = store.0.lock().unwrap();
        assert_eq!(state.trace_unlocked, trace);
        assert_eq!(
            (state.append_count, state.trace_count),
            (1, usize::from(trace))
        );
    }
    Ok(())
}

#[test]
fn ephemeral_append_is_explicit_and_deduplicates_the_signed_envelope() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    let disabled = kernel(false)?;
    assert!(publish(&disabled, &receipt).is_err());
    assert!(disabled.receipt_log().is_empty());
    let local = kernel(true)?;
    publish(&local, &receipt)?;
    publish(&local, &receipt)?;
    assert!(publish(&local, &signed(RECEIPT_SEED)?).is_err());
    assert_eq!(local.receipt_log().len(), 1);
    Ok(())
}

const BINDING: SettlementStoreBinding = SettlementStoreBinding::from_digest([29; 32]);

impl Store {
    fn append(
        &self,
        receipt: &ChioReceipt,
        pending: Option<PendingSettlementObservation>,
    ) -> Result<(), ReceiptStoreError> {
        let mut state = self.0.lock().unwrap();
        state.append_count += 1;
        state.pending = pending;
        if pending.is_some() {
            state.deliveries.push("seed");
        }
        state.row = Some(receipt.clone());
        state.commitment = Some(RetainedReceiptCommitment {
            entry_seq: 1,
            receipt_id: receipt.id.clone(),
            receipt_sha256: sha256_hex(&chio_core::canonical_json_bytes(receipt).unwrap()),
            kernel_key: Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key(),
        });
        if state.lose_ack {
            return Err(ReceiptStoreError::Timeout {
                operation: "append".into(),
                timeout_ms: 1,
            });
        }
        Ok(())
    }
}

impl SettlementOutcomeStore for Store {
    fn settlement_store_binding(&self) -> SettlementStoreBinding {
        BINDING
    }
    fn claim_receipt(
        &self,
        receipt_id: &str,
        worker_id: &str,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<SettlementAttemptClaim>, SettlementRouteError> {
        let mut state = self.0.lock().unwrap();
        assert_eq!(state.row.as_ref().unwrap().id, receipt_id);
        assert!(state.pending.unwrap().next_visible_at_ms <= now_ms);
        state.deliveries.push("claim");
        if state.lease {
            return Ok(Some(SettlementAttemptClaim {
                receipt_id: receipt_id.into(),
                finalized_at: state
                    .row
                    .as_ref()
                    .ok_or_else(|| SettlementRouteError::InvalidRecord {
                        detail: "missing row".into(),
                    })?
                    .timestamp,
                attempts: 0,
                row_version: 1,
                lease_owner: worker_id.into(),
                lease_token: "token".into(),
                lease_until_ms: now_ms.saturating_add(lease_ms),
            }));
        }
        // A drain worker owns the seeded attempt. Never invoke another hook.
        Ok(None)
    }
    fn claim_due(
        &self,
        _: &str,
        _: u64,
        _: u64,
        _: usize,
    ) -> Result<Vec<SettlementAttemptClaim>, SettlementRouteError> {
        unreachable!("no drain in this test")
    }
    fn record_claimed_outcome(
        &self,
        _: &SettlementAttemptClaim,
        _: &SettlementRoutingInput,
        _: RetryPolicy,
        _: u64,
    ) -> Result<SettlementRoute, SettlementRouteError> {
        unreachable!("inline observer did not obtain a lease")
    }
}

impl SettlementHook for Store {
    fn observe(
        &self,
        _: &SettlementObservation,
        _: &SettlementIdempotencyKey,
    ) -> Result<SettlementOutcome, SettlementHookError> {
        unreachable!("inline observer did not obtain a lease")
    }
}

#[test]
fn atomic_seed_precedes_trace_and_claim_and_never_repeats() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    for (lose_ack, trace, expected) in [
        (false, true, vec!["seed", "trace", "claim"]),
        (false, false, vec!["seed", "claim"]),
        (true, true, vec!["seed"]),
    ] {
        let (mut kernel, store) = durable()?;
        store.0.lock().unwrap().lose_ack = lose_ack;
        if trace {
            kernel.set_runtime_trace_observer(store.clone());
        }
        let pin = Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key();
        kernel.set_settlement_observer_runtime(
            store.clone(),
            store.clone(),
            RetryPolicy::default(),
            crate::SettlementDrainTrust::from(pin),
        )?;
        let first = publish(&kernel, &receipt);
        if lose_ack {
            assert!(matches!(
                first,
                Err(KernelError::ReceiptAppendOutcomeUnknown { .. })
            ));
        } else {
            first?;
        }
        assert!(matches!(
            publish(&kernel, &receipt),
            Err(KernelError::DurableAdmission(_))
        ));
        let state = store.0.lock().unwrap();
        assert_eq!(state.append_count, 1);
        assert_eq!(state.deliveries, expected);
    }
    Ok(())
}

#[test]
fn local_misses_require_positive_capacity_and_no_possible_eviction() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    let disabled = kernel_with_capacity(true, 0)?;
    assert!(publish(&disabled, &receipt).is_err());
    assert!(disabled.receipt_log().is_empty());
    let mut inconsistent = kernel_with_capacity(true, 1)?;
    inconsistent.config.memory_budget.receipt_mirror_capacity = 2;
    assert!(publish(&inconsistent, &receipt).is_err());

    let local = kernel_with_capacity(true, 1)?;
    publish(&local, &receipt)?;
    publish(&local, &receipt)?;
    let mut body = receipt.body();
    body.id = "ordinary".into();
    body.timestamp += 1;
    let other = ChioReceipt::sign(
        body,
        &RoleSigner::new(
            AuthorityRole::Receipt,
            Arc::new(Keypair::from_seed(&[RECEIPT_SEED; 32])),
        ),
    )?;
    assert_ne!(other.id, receipt.id);
    assert!(publish(&local, &other).is_err());
    // Ordinary receipts may still evict. A later terminal retry cannot infer absence.
    local.record_chio_receipt(&local.authority_snapshot(), &other)?;
    assert!(publish(&local, &receipt).is_err());
    assert_eq!(
        local
            .receipt_log()
            .get(0)
            .ok_or("missing ordinary receipt")?
            .id,
        other.id
    );
    Ok(())
}

#[test]
fn duplicate_local_rows_and_late_insertions_cannot_become_a_second_append() -> TestResult {
    let local = kernel(true)?;
    let receipt = signed(RECEIPT_SEED)?;
    let mut checks = 0;
    let result = publish_checked(&local, &receipt, &mut || {
        checks += 1;
        if checks == 3 {
            local.append_chio_receipt_to_local_log(receipt.clone());
        }
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(local.receipt_log().len(), 1);
    local.append_chio_receipt_to_local_log(receipt.clone());
    assert!(publish(&local, &receipt).is_err());
    assert_eq!(local.receipt_log().len(), 2);
    Ok(())
}

#[test]
fn stale_history_or_ack_readback_stops_before_the_next_effect() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    for after_append in [false, true] {
        let (mut kernel, store) = durable()?;
        kernel.set_runtime_trace_observer(store.clone());
        let result = publish_checked(&kernel, &receipt, &mut || {
            let state = store.0.try_lock().map_err(|_| conflict())?;
            if (!after_append && state.commitment_reads > 0)
                || (after_append && state.row_reads > 1)
            {
                return Err(KernelError::DurableAdmission("expired".into()));
            }
            Ok(())
        });
        assert!(
            matches!(result, Err(KernelError::DurableAdmission(message)) if message == "expired")
        );
        let state = store.0.lock().map_err(|_| "poisoned store")?;
        assert_eq!(state.append_count, usize::from(after_append));
        assert_eq!(state.trace_count, 0);
        assert!(kernel.receipt_log().is_empty());
    }
    Ok(())
}

#[test]
fn stale_owner_after_projection_cannot_deliver_and_replay_cannot_infer_delivery() -> TestResult {
    let (mut kernel, store) = durable()?;
    kernel.set_runtime_trace_observer(store.clone());
    let receipt = signed(RECEIPT_SEED)?;
    assert!(publish_checked(&kernel, &receipt, &mut || {
        let mirror = kernel.receipt_log.try_lock().map_err(|_| conflict())?;
        if !mirror.is_empty() {
            return Err(conflict());
        }
        Ok(())
    })
    .is_err());
    assert_eq!(kernel.receipt_log().len(), 1);
    assert!(publish(&kernel, &receipt).is_err());
    let state = store.0.lock().map_err(|_| "poisoned store")?;
    assert_eq!((state.append_count, state.trace_count), (1, 0));
    Ok(())
}

#[test]
fn durable_replay_still_requires_the_claim_after_reading_the_commitment() -> TestResult {
    let (kernel, store) = durable()?;
    let receipt = signed(RECEIPT_SEED)?;
    publish(&kernel, &receipt)?;
    assert!(publish_checked(&kernel, &receipt, &mut || {
        if store.0.try_lock().map_err(|_| conflict())?.commitment_reads > 1 {
            return Err(conflict());
        }
        Ok(())
    })
    .is_err());
    assert_eq!(
        store.0.lock().map_err(|_| "poisoned store")?.append_count,
        1
    );
    Ok(())
}

#[test]
fn stale_owner_after_trace_or_settlement_lease_prevents_the_next_callback() -> TestResult {
    let receipt = signed(RECEIPT_SEED)?;
    for stop in ["trace", "claim"] {
        let (mut kernel, store) = durable()?;
        kernel.set_runtime_trace_observer(store.clone());
        store.0.lock().map_err(|_| "poisoned store")?.lease = true;
        kernel.set_settlement_observer_runtime(
            store.clone(),
            store.clone(),
            RetryPolicy::default(),
            crate::SettlementDrainTrust::from(Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key()),
        )?;
        let result = publish_checked(&kernel, &receipt, &mut || {
            if store
                .0
                .try_lock()
                .map_err(|_| conflict())?
                .deliveries
                .contains(&stop)
            {
                return Err(KernelError::DurableAdmission("claim changed".into()));
            }
            Ok(())
        });
        match stop {
            "trace" => assert!(
                matches!(result, Err(KernelError::DurableAdmission(message)) if message == "claim changed")
            ),
            _ => assert!(
                matches!(result, Err(KernelError::DeliveryFailedAfterReceipt {source, ..})
                if matches!(*source, KernelError::DurableAdmission(ref message) if message == "claim changed"))
            ),
        }
        let state = store.0.lock().map_err(|_| "poisoned store")?;
        assert_eq!(state.deliveries.last(), Some(&stop));
        assert_eq!(state.append_count, 1);
    }
    Ok(())
}

#[test]
fn settlement_clocks_cannot_carry_a_stale_owner_into_append_or_claim() -> TestResult {
    use chio_security_types::clock::{Clock, ClockError, ClockReading, FixedClock};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountingClock(AtomicUsize);
    impl Clock for CountingClock {
        fn read(&self) -> Result<ClockReading, ClockError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            FixedClock::new(100).read()
        }
    }
    let receipt = signed(RECEIPT_SEED)?;
    for expire_on_read in [1, 2] {
        let (mut kernel, store) = durable()?;
        kernel.set_runtime_trace_observer(store.clone());
        kernel.set_settlement_observer_runtime(
            store.clone(),
            store.clone(),
            RetryPolicy::default(),
            crate::SettlementDrainTrust::from(Keypair::from_seed(&[RECEIPT_SEED; 32]).public_key()),
        )?;
        let clock = Arc::new(CountingClock(AtomicUsize::new(0)));
        kernel.clock = clock.clone();
        let mut observed = false;
        let result = publish_checked(&kernel, &receipt, &mut || {
            if kernel.clock_fence.try_lock().is_err() || kernel.receipt_log.try_lock().is_err() {
                return Err(conflict());
            }
            if clock.0.load(Ordering::SeqCst) >= expire_on_read {
                observed = true;
                return Err(conflict());
            }
            Ok(())
        });
        assert!(observed && result.is_err());
        let state = store.0.lock().map_err(|_| "poisoned store")?;
        assert_eq!(state.append_count, expire_on_read - 1);
        assert_eq!(state.trace_count, expire_on_read - 1);
        assert!(!state.deliveries.contains(&"claim"));
    }
    Ok(())
}

#[test]
fn recursive_publication_is_refused_and_a_panicking_check_cannot_poison_replay() -> TestResult {
    let (kernel, store) = durable()?;
    let receipt = signed(RECEIPT_SEED)?;
    let mut rank_refused = false;
    let result = publish_checked(&kernel, &receipt, &mut || {
        if store.0.try_lock().map_err(|_| conflict())?.commitment_reads > 0 {
            rank_refused = kernel.lock_receipt_publication(true).is_err();
            panic!("claim read interrupted");
        }
        Ok(())
    });
    assert!(rank_refused);
    assert!(matches!(result, Err(KernelError::Internal(_))));
    assert_eq!(
        store.0.lock().map_err(|_| "poisoned store")?.append_count,
        0
    );
    publish(&kernel, &receipt)?;
    assert_eq!(
        store.0.lock().map_err(|_| "poisoned store")?.append_count,
        1
    );
    Ok(())
}

#[test]
fn local_append_refuses_a_contended_mirror_without_waiting() -> TestResult {
    let local = kernel(true)?;
    let receipt = signed(RECEIPT_SEED)?;
    let held = local.receipt_log.lock().map_err(|_| "poisoned log")?;
    assert!(local.append_unseen_local_outbox_receipt(&receipt).is_err());
    assert!(held.is_empty());
    drop(held);
    publish(&local, &receipt)?;
    Ok(())
}

#[test]
fn first_refusal_prevents_history_and_barrier_refusal_prevents_append() -> TestResult {
    let (kernel, store) = durable()?;
    let receipt = signed(RECEIPT_SEED)?;
    for refuse_at in [1, 2] {
        let mut checks = 0;
        assert!(publish_checked(&kernel, &receipt, &mut || {
            checks += 1;
            if checks == refuse_at {
                return Err(conflict());
            }
            Ok(())
        })
        .is_err());
        assert_eq!(checks, refuse_at);
        let state = store.0.try_lock().map_err(|_| "store lock")?;
        assert_eq!(
            (state.row_reads, state.commitment_reads, state.append_count),
            (0, 0, 0)
        );
    }
    Ok(())
}

#[test]
fn acknowledged_commit_retains_its_id_when_local_projection_is_contended() -> TestResult {
    let (mut kernel, store) = durable()?;
    kernel.set_runtime_trace_observer(store.clone());
    let receipt = signed(RECEIPT_SEED)?;
    let held = kernel.receipt_log.lock().map_err(|_| "mirror lock")?;
    assert!(
        matches!(publish(&kernel, &receipt), Err(KernelError::DeliveryFailedAfterReceipt { receipt_id, step: ReceiptDeliveryStep::Trace, .. }) if receipt_id == receipt.id)
    );
    assert!(held.is_empty());
    drop(held);
    assert!(publish(&kernel, &receipt).is_err());
    let state = store.0.try_lock().map_err(|_| "store lock")?;
    assert_eq!((state.append_count, state.trace_count), (1, 0));
    Ok(())
}
