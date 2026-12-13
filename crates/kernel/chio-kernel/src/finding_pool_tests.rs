use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::{Keypair, PublicKey};
use chio_core::receipt::lineage::ChildRequestReceipt;

use super::*;
use crate::receipt_store::{ReceiptStore, ReceiptStoreError};
use crate::{
    HotPathDeadlineConfig, KernelConfig, MemoryBudgetConfig, DEFAULT_CHECKPOINT_BATCH_SIZE,
    DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
};

#[derive(Default)]
pub(crate) struct RecordingLedger {
    debit_pins: Vec<RecordedDebitPins>,
    decisions: Mutex<Vec<FindingPoolTerminalDecision>>,
    claims: Mutex<Vec<(String, u64, Option<String>)>>,
    active_claim_operations: Mutex<Vec<String>>,
    recovery_releases: Mutex<Vec<String>>,
    unknown_dispatch_finalizations: Mutex<Vec<String>>,
    outbox: Mutex<Vec<ChioReceipt>>,
    acknowledged: Mutex<Vec<String>>,
    delivery_claims: Mutex<Vec<(String, String, u64)>>,
    receipt_authority: Mutex<Option<chio_core::crypto::PublicKey>>,
    receipt_sink_id: Mutex<Option<String>>,
    delay_pending_reads: AtomicBool,
    fail_next_acknowledgement: AtomicBool,
    active_pending_reads: AtomicUsize,
    max_active_pending_reads: AtomicUsize,
    active_delivery_claims: AtomicUsize,
    max_active_delivery_claims: AtomicUsize,
    trusted_time_high_water_unix_ms: AtomicU64,
}

impl RecordingLedger {
    pub(crate) fn receipt_sink_id(&self) -> Option<String> {
        self.receipt_sink_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn unknown_dispatch_finalizations(&self) -> Vec<String> {
        self.unknown_dispatch_finalizations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn pending_mutation_receipts(
        &self,
    ) -> Result<Vec<ChioReceipt>, FindingPoolLedgerError> {
        let outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        let acknowledged = self.acknowledged.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test ack lock was poisoned".to_owned())
        })?;
        Ok(outbox
            .iter()
            .filter(|receipt| !acknowledged.contains(&receipt.id))
            .cloned()
            .collect())
    }

    pub(crate) fn clear_active_claim_operations(&self) {
        self.active_claim_operations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn store_attestation(
        &self,
        mutation: FindingPoolMutation,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let receipt = attestor(&mutation)?;
        let Ok(receipt_authority) = self.receipt_authority.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test receipt authority lock was poisoned".to_owned(),
            ));
        };
        match receipt_authority.as_ref() {
            Some(authority) if authority != &receipt.kernel_key => {
                return Err(FindingPoolLedgerError::Receipt(
                    "finding pool mutation receipt authority changed".to_owned(),
                ));
            }
            Some(_) => {}
            None => return Err(FindingPoolLedgerError::ReceiptAuthorityMissing),
        }
        drop(receipt_authority);
        let Ok(mut outbox) = self.outbox.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test outbox lock was poisoned".to_owned(),
            ));
        };
        outbox.push(receipt);
        Ok(())
    }
}

impl FindingPoolLedger for RecordingLedger {
    fn contains_purchase(&self, _purchase_id: &str) -> Result<bool, FindingPoolLedgerError> {
        Ok(true)
    }

    fn replay_debit(
        &self,
        _replay: &AuthorizedFindingPoolDebitReplay,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        Err(FindingPoolLedgerError::ReplayConflict)
    }

    fn list_claimed_admission_operations(
        &self,
        after_operation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, FindingPoolLedgerError> {
        let mut operations = self
            .active_claim_operations
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
            })?
            .clone();
        operations.sort();
        operations.dedup();
        Ok(operations
            .into_iter()
            .filter(|operation_id| {
                after_operation_id.is_none_or(|after| operation_id.as_str() > after)
            })
            .take(limit)
            .collect())
    }

    fn debit(
        &self,
        _debit: &AuthorizedFindingPoolDebit,
        _attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        Err(FindingPoolLedgerError::Storage(
            "unexpected test debit".to_owned(),
        ))
    }

    fn claim(
        &self,
        claim: &AuthorizedFindingPoolClaim,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let Ok(mut claims) = self.claims.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test claim lock was poisoned".to_owned(),
            ));
        };
        claims.push((
            claim.purchase_id().to_owned(),
            claim.claimed_at_unix_ms(),
            claim.tenant_id().map(str::to_owned),
        ));
        drop(claims);
        let mut active_claim_operations = self.active_claim_operations.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
        })?;
        if !active_claim_operations
            .iter()
            .any(|operation_id| operation_id == claim.durable_admission_operation_id())
        {
            active_claim_operations.push(claim.durable_admission_operation_id().to_owned());
        }
        drop(active_claim_operations);
        self.store_attestation(
            FindingPoolMutation {
                schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
                kind: FindingPoolMutationKind::Claim,
                purchase_id: claim.purchase_id().to_owned(),
                tenant_id: claim.tenant_id().map(str::to_owned),
                allocation_id: "allocation:test".to_owned(),
                allocation_envelope_sha256: "a".repeat(64),
                amount_units: claim.amount_units().to_string(),
                currency: claim.currency().to_owned(),
                state: FindingPoolDebitState::Reserved,
                reserved_after_units: claim.amount_units().to_string(),
                spent_after_units: "0".to_owned(),
                remaining_after_units: "75".to_owned(),
                occurred_at_unix_ms: claim.claimed_at_unix_ms().to_string(),
                durable_admission_operation_id: Some(
                    claim.durable_admission_operation_id().to_owned(),
                ),
            },
            attestor,
        )?;
        Ok(())
    }

    fn release_claimed_before_dispatch(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        self.active_claim_operations
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
            })?
            .retain(|operation_id| operation_id != release.durable_admission_operation_id());
        self.recovery_releases
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage(
                    "test recovery release lock was poisoned".to_owned(),
                )
            })?
            .push(release.durable_admission_operation_id().to_owned());
        self.store_attestation(
            FindingPoolMutation {
                schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
                kind: FindingPoolMutationKind::Release,
                purchase_id: "purchase:test".to_owned(),
                tenant_id: None,
                allocation_id: "allocation:test".to_owned(),
                allocation_envelope_sha256: "a".repeat(64),
                amount_units: "25".to_owned(),
                currency: "USD".to_owned(),
                state: FindingPoolDebitState::Released,
                reserved_after_units: "0".to_owned(),
                spent_after_units: "0".to_owned(),
                remaining_after_units: "100".to_owned(),
                occurred_at_unix_ms: release.released_at_unix_ms().to_string(),
                durable_admission_operation_id: Some(
                    release.durable_admission_operation_id().to_owned(),
                ),
            },
            attestor,
        )
    }

    fn release_claimed_after_verified_no_effect(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        self.release_claimed_before_dispatch(release, attestor)
    }

    fn finalize_claimed_after_unknown_dispatch(
        &self,
        terminal: &AuthorizedFindingPoolUnknownDispatchTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        self.active_claim_operations
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
            })?
            .retain(|operation_id| operation_id != terminal.durable_admission_operation_id());
        self.unknown_dispatch_finalizations
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage(
                    "test unknown-dispatch finalization lock was poisoned".to_owned(),
                )
            })?
            .push(terminal.durable_admission_operation_id().to_owned());
        self.store_attestation(
            FindingPoolMutation {
                schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
                kind: FindingPoolMutationKind::Finalize,
                purchase_id: "purchase:test".to_owned(),
                tenant_id: None,
                allocation_id: "allocation:test".to_owned(),
                allocation_envelope_sha256: "a".repeat(64),
                amount_units: "25".to_owned(),
                currency: "USD".to_owned(),
                state: FindingPoolDebitState::Finalized,
                reserved_after_units: "0".to_owned(),
                spent_after_units: "25".to_owned(),
                remaining_after_units: "75".to_owned(),
                occurred_at_unix_ms: terminal.finalized_at_unix_ms().to_string(),
                durable_admission_operation_id: Some(
                    terminal.durable_admission_operation_id().to_owned(),
                ),
            },
            attestor,
        )
    }

    fn settle(
        &self,
        terminal: &AuthorizedFindingPoolTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let Ok(mut decisions) = self.decisions.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test decision lock was poisoned".to_owned(),
            ));
        };
        decisions.push(terminal.decision());
        drop(decisions);
        let (kind, state, spent_after, remaining_after) = match terminal.decision() {
            FindingPoolTerminalDecision::Finalize => (
                FindingPoolMutationKind::Finalize,
                FindingPoolDebitState::Finalized,
                terminal.amount_units(),
                75,
            ),
            FindingPoolTerminalDecision::Release => (
                FindingPoolMutationKind::Release,
                FindingPoolDebitState::Released,
                0,
                100,
            ),
        };
        self.store_attestation(
            FindingPoolMutation {
                schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
                kind,
                purchase_id: terminal.purchase_id().to_owned(),
                tenant_id: None,
                allocation_id: "allocation:test".to_owned(),
                allocation_envelope_sha256: "a".repeat(64),
                amount_units: terminal.amount_units().to_string(),
                currency: terminal.currency().to_owned(),
                state,
                reserved_after_units: "0".to_owned(),
                spent_after_units: spent_after.to_string(),
                remaining_after_units: remaining_after.to_string(),
                occurred_at_unix_ms: terminal.occurred_at_unix_ms().to_string(),
                durable_admission_operation_id: None,
            },
            attestor,
        )?;
        Ok(FindingPoolDebitReceipt {
            purchase_id: terminal.purchase_id().to_owned(),
            allocation_id: "allocation:test".to_owned(),
            allocation_envelope_sha256: "a".repeat(64),
            amount_units: terminal.amount_units(),
            currency: terminal.currency().to_owned(),
            state: match terminal.decision() {
                FindingPoolTerminalDecision::Finalize => FindingPoolDebitState::Finalized,
                FindingPoolTerminalDecision::Release => FindingPoolDebitState::Released,
            },
            reserved_after_units: 0,
            spent_after_units: terminal.amount_units(),
            remaining_after_units: 0,
            replayed: false,
        })
    }

    fn claim_pending_mutation_receipts(
        &self,
        claimant_id: &str,
        claimed_at_unix_ms: u64,
        lease_ms: u64,
        limit: usize,
    ) -> Result<Vec<ChioReceipt>, FindingPoolLedgerError> {
        let mut claims = self.delivery_claims.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test delivery claim lock was poisoned".to_owned())
        })?;
        let active = self.active_pending_reads.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active_pending_reads
            .fetch_max(active, Ordering::SeqCst);
        if self.delay_pending_reads.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        let acknowledged = self.acknowledged.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test ack lock was poisoned".to_owned())
        })?;
        let pending = outbox
            .iter()
            .filter(|receipt| {
                !acknowledged.contains(&receipt.id)
                    && !claims.iter().any(|(receipt_id, _, expires_at)| {
                        receipt_id == &receipt.id && *expires_at > claimed_at_unix_ms
                    })
            })
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        let claim_expires_at = claimed_at_unix_ms
            .checked_add(lease_ms)
            .ok_or_else(|| FindingPoolLedgerError::Receipt("test claim overflowed".to_owned()))?;
        for receipt in &pending {
            claims.retain(|(receipt_id, _, _)| receipt_id != &receipt.id);
            claims.push((receipt.id.clone(), claimant_id.to_owned(), claim_expires_at));
        }
        let active_delivery_claims = self
            .active_delivery_claims
            .fetch_add(pending.len(), Ordering::SeqCst)
            .saturating_add(pending.len());
        self.max_active_delivery_claims
            .fetch_max(active_delivery_claims, Ordering::SeqCst);
        self.active_pending_reads.fetch_sub(1, Ordering::SeqCst);
        Ok(pending)
    }

    fn acknowledge_mutation_receipt(
        &self,
        receipt_id: &str,
        claimant_id: &str,
        _acknowledged_at_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError> {
        let outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        if !outbox.iter().any(|receipt| receipt.id == receipt_id) {
            return Err(FindingPoolLedgerError::Receipt(
                "test tried to acknowledge an unknown receipt".to_owned(),
            ));
        }
        drop(outbox);
        let mut claims = self.delivery_claims.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test delivery claim lock was poisoned".to_owned())
        })?;
        if !claims.iter().any(|(claimed_receipt_id, owner, _)| {
            claimed_receipt_id == receipt_id && owner == claimant_id
        }) {
            return Err(FindingPoolLedgerError::Receipt(
                "test tried to acknowledge another worker's claim".to_owned(),
            ));
        }
        if self.fail_next_acknowledgement.swap(false, Ordering::SeqCst) {
            claims.retain(|(claimed_receipt_id, _, _)| claimed_receipt_id != receipt_id);
            self.active_delivery_claims.fetch_sub(1, Ordering::SeqCst);
            return Err(FindingPoolLedgerError::Storage(
                "injected post-projection acknowledgement failure".to_owned(),
            ));
        }
        drop(claims);
        let mut acknowledged = self.acknowledged.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test ack lock was poisoned".to_owned())
        })?;
        if !acknowledged.iter().any(|existing| existing == receipt_id) {
            acknowledged.push(receipt_id.to_owned());
        }
        self.active_delivery_claims.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }

    fn has_pending_mutation_receipts(&self) -> Result<bool, FindingPoolLedgerError> {
        let outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        let acknowledged = self.acknowledged.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test ack lock was poisoned".to_owned())
        })?;
        Ok(outbox
            .iter()
            .any(|receipt| !acknowledged.contains(&receipt.id)))
    }
}

struct RecordedDebitPins {
    purchase_id: &'static str,
    tenant: Option<&'static str>,
    usage: FindingPoolDebitUse,
    allocation: PublicKey,
    purchaser: PublicKey,
}

impl FindingPoolDebitAuthorityResolver for RecordingLedger {
    fn resolve_debit_authorities(
        &self,
        purchase_id: &str,
        tenant_id: Option<&str>,
        usage: FindingPoolDebitUse,
    ) -> Result<FindingPoolDebitAuthorities, FindingPoolLedgerError> {
        let mut matches = self.debit_pins.iter().filter(|pins| {
            pins.purchase_id == purchase_id && pins.tenant == tenant_id && pins.usage == usage
        });
        let pins = matches
            .next()
            .ok_or(FindingPoolLedgerError::ReservationMissing)?;
        if matches.next().is_some() {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        Ok(FindingPoolDebitAuthorities {
            allocation: pins.allocation.clone(),
            purchaser: pins.purchaser.clone(),
        })
    }
}

impl QualifiedFindingPoolLedger for RecordingLedger {
    fn debit_authority_resolver(&self) -> &dyn FindingPoolDebitAuthorityResolver {
        self
    }

    fn ledger_domain(&self) -> &str {
        "ledger:test-recording"
    }

    fn ledger_store_binding_sha256(&self) -> &str {
        "abababababababababababababababababababababababababababababababab"
    }

    fn advance_trusted_time_floor(
        &self,
        observed_unix_ms: u64,
    ) -> Result<u64, FindingPoolLedgerError> {
        Ok(self
            .trusted_time_high_water_unix_ms
            .fetch_max(observed_unix_ms, Ordering::SeqCst)
            .max(observed_unix_ms))
    }

    fn bind_receipt_authority(
        &self,
        authority: &chio_core::crypto::PublicKey,
    ) -> Result<(), FindingPoolLedgerError> {
        let mut bound = self.receipt_authority.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test receipt authority lock was poisoned".to_owned())
        })?;
        match bound.as_ref() {
            Some(existing) if existing != authority => {
                Err(FindingPoolLedgerError::ReceiptAuthorityMismatch)
            }
            Some(_) => Ok(()),
            None => {
                *bound = Some(authority.clone());
                Ok(())
            }
        }
    }

    fn bind_receipt_configuration(
        &self,
        authority: &chio_core::crypto::PublicKey,
        receipt_sink_id: &str,
    ) -> Result<(), FindingPoolLedgerError> {
        if receipt_sink_id.is_empty() {
            return Err(FindingPoolLedgerError::InvalidReceiptSink);
        }
        let mut bound_authority = self.receipt_authority.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test receipt authority lock was poisoned".to_owned())
        })?;
        let mut bound_sink = self.receipt_sink_id.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test receipt sink lock was poisoned".to_owned())
        })?;
        if bound_authority
            .as_ref()
            .is_some_and(|existing| existing != authority)
        {
            return Err(FindingPoolLedgerError::ReceiptAuthorityMismatch);
        }
        if bound_sink
            .as_deref()
            .is_some_and(|existing| existing != receipt_sink_id)
        {
            return Err(FindingPoolLedgerError::ReceiptSinkMismatch);
        }
        *bound_authority = Some(authority.clone());
        *bound_sink = Some(receipt_sink_id.to_owned());
        Ok(())
    }

    fn bind_receipt_sink(&self, receipt_sink_id: &str) -> Result<(), FindingPoolLedgerError> {
        if receipt_sink_id.is_empty() {
            return Err(FindingPoolLedgerError::InvalidReceiptSink);
        }
        let mut bound = self.receipt_sink_id.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test receipt sink lock was poisoned".to_owned())
        })?;
        match bound.as_deref() {
            Some(existing) if existing != receipt_sink_id => {
                Err(FindingPoolLedgerError::ReceiptSinkMismatch)
            }
            Some(_) => Ok(()),
            None => {
                *bound = Some(receipt_sink_id.to_owned());
                Ok(())
            }
        }
    }
}

struct RecordingReceiptStore {
    receipts: Mutex<Vec<ChioReceipt>>,
    sink_id: String,
    delay_appends: AtomicBool,
}

impl RecordingReceiptStore {
    fn new(sink_id: String) -> Self {
        Self {
            receipts: Mutex::new(Vec::new()),
            sink_id,
            delay_appends: AtomicBool::new(false),
        }
    }
}

impl ReceiptStore for RecordingReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        if self.delay_appends.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        self.receipts
            .lock()
            .map_err(|_| ReceiptStoreError::Conflict("test receipt lock was poisoned".to_owned()))?
            .push(receipt.clone());
        Ok(())
    }

    fn durable_sink_id(&self) -> Option<&str> {
        Some(&self.sink_id)
    }

    fn load_chio_receipt(
        &self,
        receipt_id: &str,
    ) -> Result<Option<ChioReceipt>, ReceiptStoreError> {
        Ok(self
            .receipts
            .lock()
            .map_err(|_| ReceiptStoreError::Conflict("test receipt lock was poisoned".to_owned()))?
            .iter()
            .find(|receipt| receipt.id == receipt_id)
            .cloned())
    }

    fn append_child_receipt(
        &self,
        _receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Ok(())
    }

    fn supports_retention(&self) -> bool {
        true
    }

    fn rotate_receipts(&self, _config: &crate::RetentionConfig) -> Result<u64, ReceiptStoreError> {
        Ok(0)
    }
}

fn kernel_with_ledger(ledger: Arc<RecordingLedger>) -> ChioKernel {
    kernel_with_keys(ledger, 91, 92)
}

fn kernel_with_keys(
    ledger: Arc<RecordingLedger>,
    kernel_key_seed: u8,
    pool_authority_seed: u8,
) -> ChioKernel {
    let sink_id = format!("receipt-sink:{:p}", Arc::as_ptr(&ledger));
    kernel_with_keys_and_store(
        ledger,
        kernel_key_seed,
        pool_authority_seed,
        Arc::new(RecordingReceiptStore::new(sink_id)),
    )
}

fn kernel_with_keys_and_store(
    ledger: Arc<RecordingLedger>,
    kernel_key_seed: u8,
    pool_authority_seed: u8,
    receipt_store: Arc<RecordingReceiptStore>,
) -> ChioKernel {
    let mut kernel = kernel_without_receipt_store(kernel_key_seed, pool_authority_seed);
    assert!(kernel.set_receipt_store_handle(receipt_store).is_ok());
    assert!(kernel.set_finding_pool_ledger(ledger).is_ok());
    kernel
}

fn kernel_without_receipt_store(kernel_key_seed: u8, pool_authority_seed: u8) -> ChioKernel {
    let mut kernel = ChioKernel::new_with_clock(
        KernelConfig {
            keypair: Keypair::from_seed(&[kernel_key_seed; 32]),
            ca_public_keys: Vec::new(),
            max_delegation_depth: 1,
            policy_hash: "finding-pool-terminal-test".to_owned(),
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
            memory_budget: MemoryBudgetConfig::defaults(),
            deadlines: HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    );
    assert!(kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[pool_authority_seed; 32]))
        .is_ok());
    kernel
}

#[test]
fn finding_pool_rejects_unqualified_retention_archive() {
    let ledger = Arc::new(RecordingLedger::default());
    let sink_id = format!("receipt-sink:{:p}", Arc::as_ptr(&ledger));
    let mut kernel = ChioKernel::new_with_clock(
        KernelConfig {
            keypair: Keypair::from_seed(&[93; 32]),
            ca_public_keys: Vec::new(),
            max_delegation_depth: 1,
            policy_hash: "finding-pool-retention-test".to_owned(),
            allow_sampling: false,
            allow_sampling_tool_use: false,
            allow_elicitation: false,
            max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
            max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            require_web3_evidence: false,
            allow_ephemeral_receipt_log: true,
            allow_ephemeral_revocation_store: true,
            checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
            retention_config: Some(crate::RetentionConfig::default()),
            memory_budget: MemoryBudgetConfig::defaults(),
            deadlines: HotPathDeadlineConfig::default(),
        },
        chio_test_support::clock::clock(),
    );
    assert!(kernel
        .set_finding_pool_receipt_authority(Keypair::from_seed(&[94; 32]))
        .is_ok());
    assert!(kernel
        .set_receipt_store_handle(Arc::new(RecordingReceiptStore::new(sink_id)))
        .is_ok());

    assert!(matches!(
        kernel.set_finding_pool_ledger(ledger),
        Err(FindingPoolLedgerError::UnqualifiedRetentionArchive)
    ));
}

pub(crate) fn purchase() -> crate::finding_purchase::VerifiedFindingPurchase {
    crate::finding_purchase::VerifiedFindingPurchase {
        finding_id: "b".repeat(64),
        listing_id: "listing:test".to_owned(),
        payload_sha256: "c".repeat(64),
        payload_media_type: "application/json".to_owned(),
        expected_status_feed_id: "status-feed/test".to_owned(),
        accepted_price: MonetaryAmount {
            units: 25,
            currency: "USD".to_owned(),
        },
        payer_key_hex: "d".repeat(64),
        reservation_id: "reservation:test".to_owned(),
        purchase_intent_id: "purchase:test".to_owned(),
        authoritative_payment_operation_id: "payment:test".to_owned(),
        accepted_bid_envelope_sha256: "e".repeat(64),
        venue_admission_envelope_sha256: "f".repeat(64),
        status_proof: None,
    }
}

fn pool_mutation_from_receipt(receipt: &ChioReceipt) -> FindingPoolMutation {
    assert!(matches!(receipt.verify_integrity_embedded_key(), Ok(true)));
    serde_json::from_value(
        receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("finding_pool_mutation"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .unwrap_or_else(|error| panic!("signed pool mutation metadata must decode: {error}"))
}

fn recorded_pool_mutation(kernel: &ChioKernel) -> FindingPoolMutation {
    let receipts = kernel.receipt_log().receipts();
    assert_eq!(receipts.len(), 1);
    pool_mutation_from_receipt(&receipts[0])
}

#[test]
fn recovered_pool_mutation_receipt_uses_its_persisted_tenant() {
    let kernel = kernel_without_receipt_store(91, 92);
    let mutation = FindingPoolMutation {
        schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
        kind: FindingPoolMutationKind::ExpiredRelease,
        purchase_id: "purchase:tenant-recovery".to_owned(),
        tenant_id: Some("tenant-recovery".to_owned()),
        allocation_id: "allocation:tenant-recovery".to_owned(),
        allocation_envelope_sha256: "a".repeat(64),
        amount_units: "25".to_owned(),
        currency: "USD".to_owned(),
        state: FindingPoolDebitState::Released,
        reserved_after_units: "0".to_owned(),
        spent_after_units: "0".to_owned(),
        remaining_after_units: "75".to_owned(),
        occurred_at_unix_ms: "12346".to_owned(),
        durable_admission_operation_id: Some("operation:tenant-recovery".to_owned()),
    };

    let receipt = kernel
        .build_finding_pool_mutation_receipt(&mutation)
        .unwrap_or_else(|error| panic!("sign recovered pool mutation: {error}"));
    assert_eq!(receipt.tenant_id.as_deref(), Some("tenant-recovery"));
    assert_eq!(
        pool_mutation_from_receipt(&receipt).tenant_id.as_deref(),
        Some("tenant-recovery")
    );
}

#[test]
fn pool_allocation_authority_rejects_non_ed25519_and_weak_keys_at_configuration() {
    let mut kernel = kernel_without_receipt_store(91, 92);
    let mut p256_bytes = [0_u8; 65];
    p256_bytes[0] = 0x04;
    let p256 = PublicKey::from_p256_sec1(&p256_bytes)
        .unwrap_or_else(|error| panic!("construct P-256 test key: {error}"));
    assert_eq!(
        kernel.set_finding_pool_allocation_authority(p256),
        Err(FindingPoolLedgerError::InvalidAllocationAuthority)
    );

    let weak =
        PublicKey::from_hex("0100000000000000000000000000000000000000000000000000000000000000")
            .unwrap_or_else(|error| panic!("construct weak Ed25519 test key: {error}"));
    assert_eq!(
        kernel.set_finding_pool_allocation_authority(weak),
        Err(FindingPoolLedgerError::InvalidAllocationAuthority)
    );

    let valid = Keypair::from_seed(&[93; 32]).public_key();
    assert_eq!(
        kernel.set_finding_pool_allocation_authority(valid.clone()),
        Ok(())
    );
    assert_eq!(kernel.finding_pool_allocation_authority(), Some(&valid));
}

#[test]
fn pool_receipt_authority_validation_rejects_invalid_keys() {
    let mut p256_bytes = [0_u8; 65];
    p256_bytes[0] = 0x04;
    let p256 = PublicKey::from_p256_sec1(&p256_bytes)
        .unwrap_or_else(|error| panic!("construct P-256 test key: {error}"));
    assert_eq!(
        crate::kernel::validate_finding_pool_receipt_authority(&p256),
        Err(FindingPoolLedgerError::InvalidReceiptAuthority)
    );

    let weak =
        PublicKey::from_hex("0100000000000000000000000000000000000000000000000000000000000000")
            .unwrap_or_else(|error| panic!("construct weak Ed25519 test key: {error}"));
    assert_eq!(
        crate::kernel::validate_finding_pool_receipt_authority(&weak),
        Err(FindingPoolLedgerError::InvalidReceiptAuthority)
    );

    let valid = Keypair::from_seed(&[94; 32]).public_key();
    assert_eq!(
        crate::kernel::validate_finding_pool_receipt_authority(&valid),
        Ok(())
    );
}

#[test]
fn delivery_capture_finalizes_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let result = kernel.settle_finding_pool_delivery(
        "operation:test",
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: MonetaryAmount {
                units: 25,
                currency: "USD".to_owned(),
            },
        },
    );
    assert!(result.is_ok());
    let Ok(decisions) = ledger.decisions.lock() else {
        panic!("test decision lock was poisoned");
    };
    assert_eq!(
        decisions.as_slice(),
        &[FindingPoolTerminalDecision::Finalize]
    );
    assert_eq!(
        recorded_pool_mutation(&kernel).kind,
        FindingPoolMutationKind::Finalize
    );
}

#[test]
fn delivery_terminal_uses_the_persisted_nondecreasing_time_floor() {
    let ledger = Arc::new(RecordingLedger::default());
    let future_floor = crate::kernel::current_unix_timestamp_ms() + 60_000;
    assert_eq!(
        ledger.advance_trusted_time_floor(future_floor),
        Ok(future_floor)
    );
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .settle_finding_pool_delivery(
            "operation:test",
            &purchase(),
            &crate::tool_outcome::SettlementDispositionV1::Capture {
                amount: MonetaryAmount {
                    units: 25,
                    currency: "USD".to_owned(),
                },
            },
        )
        .is_ok());
    assert_eq!(
        recorded_pool_mutation(&kernel).occurred_at_unix_ms,
        future_floor.to_string()
    );
}

#[test]
fn dispatch_claims_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    let Ok(claims) = ledger.claims.lock() else {
        panic!("test claim lock was poisoned");
    };
    assert_eq!(
        claims.as_slice(),
        &[("purchase:test".to_owned(), 12_345, None)]
    );
    drop(claims);
    let pending = ledger
        .pending_mutation_receipts()
        .unwrap_or_else(|error| panic!("signed claim outbox must be readable: {error}"));
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pool_mutation_from_receipt(&pending[0]).kind,
        FindingPoolMutationKind::Claim
    );
    assert!(kernel.receipt_log().is_empty());
}

#[test]
fn dispatch_claim_uses_the_persisted_nondecreasing_time_floor() {
    let ledger = Arc::new(RecordingLedger::default());
    assert_eq!(ledger.advance_trusted_time_floor(50_000), Ok(50_000));
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    let Ok(claims) = ledger.claims.lock() else {
        panic!("test claim lock was poisoned");
    };
    assert_eq!(
        claims.as_slice(),
        &[("purchase:test".to_owned(), 50_000, None)]
    );
}

#[test]
fn dispatch_claim_uses_the_request_scoped_authenticated_tenant() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let _tenant_scope =
        kernel.scope_receipt_tenant_id_for_request("request:test", Some("tenant-A".to_owned()));
    let _thread_scope = crate::kernel::scope_receipt_tenant_id(None);
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    let Ok(claims) = ledger.claims.lock() else {
        panic!("test claim lock was poisoned");
    };
    assert_eq!(
        claims.as_slice(),
        &[(
            "purchase:test".to_owned(),
            12_345,
            Some("tenant-A".to_owned())
        )]
    );
}

#[test]
fn startup_reconciliation_does_not_complete_behind_an_active_outbox_lease() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    let now = crate::kernel::current_unix_timestamp_ms();
    let claimed = ledger
        .claim_pending_mutation_receipts("worker:crashed", now, 60_000, 1)
        .unwrap_or_else(|error| panic!("claim pending receipt: {error}"));
    assert_eq!(claimed.len(), 1);

    assert!(kernel
        .reconcile_finding_pool_mutation_receipts()
        .is_err_and(|error| error.to_string().contains("still leased")));
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.len() == 1));
}

#[test]
fn pre_dispatch_recovery_releases_the_bound_pool_claim() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    assert_eq!(ledger.advance_trusted_time_floor(50_000), Ok(50_000));
    assert!(kernel
        .release_finding_pool_claim_before_dispatch("operation:test", 12_346)
        .is_ok());
    let Ok(releases) = ledger.recovery_releases.lock() else {
        panic!("test recovery release lock was poisoned");
    };
    assert_eq!(releases.as_slice(), &["operation:test".to_owned()]);
    drop(releases);
    let receipts = kernel.receipt_log().receipts();
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        pool_mutation_from_receipt(&receipts[1]).occurred_at_unix_ms,
        "50000"
    );
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.is_empty()));
}

#[test]
fn verified_post_commit_no_effect_releases_the_bound_pool_claim() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    assert_eq!(ledger.advance_trusted_time_floor(50_000), Ok(50_000));
    assert!(kernel
        .release_finding_pool_claim_after_verified_no_effect("operation:test", 12_346)
        .is_ok());
    let Ok(releases) = ledger.recovery_releases.lock() else {
        panic!("test recovery release lock was poisoned");
    };
    assert_eq!(releases.as_slice(), &["operation:test".to_owned()]);
    drop(releases);
    let receipts = kernel.receipt_log().receipts();
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        pool_mutation_from_receipt(&receipts[1]).occurred_at_unix_ms,
        "50000"
    );
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.is_empty()));
}

#[test]
fn unknown_dispatch_recovery_finalizes_the_bound_pool_claim() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    assert_eq!(ledger.advance_trusted_time_floor(50_000), Ok(50_000));
    assert!(kernel
        .finalize_finding_pool_claim_after_unknown_dispatch("operation:test", 12_346)
        .is_ok());
    let Ok(finalizations) = ledger.unknown_dispatch_finalizations.lock() else {
        panic!("test unknown-dispatch finalization lock was poisoned");
    };
    assert_eq!(finalizations.as_slice(), &["operation:test".to_owned()]);
    drop(finalizations);
    let receipts = kernel.receipt_log().receipts();
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        pool_mutation_from_receipt(&receipts[1]).occurred_at_unix_ms,
        "50000"
    );
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.is_empty()));
}

#[test]
fn dispatch_rejects_a_pool_reservation_without_durable_admission() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));

    assert_eq!(
        kernel.claim_finding_pool_delivery(&purchase(), "request:test", 12_345, None),
        Err(FindingPoolLedgerError::DurableAdmissionRequired)
    );
    assert!(ledger
        .claims
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
    assert!(ledger
        .outbox
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
}

#[test]
fn pool_ledger_requires_a_durable_ordinary_receipt_store_at_configuration() {
    let ledger = Arc::new(RecordingLedger::default());
    let mut kernel = kernel_without_receipt_store(91, 92);

    assert_eq!(
        kernel.set_finding_pool_ledger(ledger.clone()),
        Err(FindingPoolLedgerError::DurableReceiptStoreMissing)
    );
    assert!(ledger
        .claims
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
    assert!(ledger
        .acknowledged
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
}

#[test]
fn configured_pool_ledger_freezes_the_ordinary_receipt_store() {
    let ledger = Arc::new(RecordingLedger::default());
    let mut kernel = kernel_with_ledger(ledger);

    let error = kernel
        .set_receipt_store(Box::new(RecordingReceiptStore::new(
            "receipt-sink:replacement".to_owned(),
        )))
        .expect_err("pool receipt history must remain on one durable store");
    assert!(error
        .to_string()
        .contains("cannot be replaced after the finding pool ledger"));
}

#[test]
fn emergency_stop_blocks_the_public_pool_debit_gate() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(ledger);
    kernel
        .emergency_stop("finding pool containment")
        .expect("engage emergency stop");

    assert_eq!(
        kernel.require_finding_pool_debit_active(),
        Err(FindingPoolDebitError::EmergencyStopped)
    );
}

#[test]
fn pending_pool_receipt_is_not_acknowledged_without_a_durable_store() {
    let ledger = Arc::new(RecordingLedger::default());
    let first_kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(first_kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    assert_eq!(
        ledger
            .pending_mutation_receipts()
            .unwrap_or_else(|error| panic!("test outbox must be readable: {error}"))
            .len(),
        1
    );

    let mut restarted = kernel_without_receipt_store(93, 92);
    assert_eq!(
        restarted.set_finding_pool_ledger(ledger.clone()),
        Err(FindingPoolLedgerError::DurableReceiptStoreMissing)
    );
    assert!(ledger
        .acknowledged
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
    assert!(ledger
        .decisions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty());
}

#[test]
fn concurrent_pool_outbox_flushers_project_each_receipt_once() {
    let ledger = Arc::new(RecordingLedger::default());
    let shared_receipt_store =
        Arc::new(RecordingReceiptStore::new("receipt-sink:shared".to_owned()));
    let producer = kernel_with_keys_and_store(
        Arc::clone(&ledger),
        91,
        92,
        Arc::clone(&shared_receipt_store),
    );
    assert!(producer
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    ledger.delay_pending_reads.store(true, Ordering::SeqCst);
    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();
    let mut kernels = Vec::new();
    for seed in 93..97 {
        let kernel = Arc::new(kernel_with_keys_and_store(
            Arc::clone(&ledger),
            seed,
            92,
            Arc::clone(&shared_receipt_store),
        ));
        kernels.push(Arc::clone(&kernel));
        let ledger = Arc::clone(&ledger);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            kernel.flush_finding_pool_mutation_receipts(ledger.as_ref())
        }));
    }
    barrier.wait();
    for handle in handles {
        assert!(handle.join().is_ok_and(|result| result.is_ok()));
    }
    assert_eq!(ledger.max_active_pending_reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        shared_receipt_store
            .receipts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );
    assert_eq!(
        kernels
            .iter()
            .map(|kernel| kernel.receipt_log().receipts().len())
            .sum::<usize>(),
        1
    );
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.is_empty()));
}

#[test]
fn one_kernel_serializes_pool_outbox_claim_append_and_acknowledgement() {
    let ledger = Arc::new(RecordingLedger::default());
    let receipt_store = Arc::new(RecordingReceiptStore::new(
        "receipt-sink:ordered".to_owned(),
    ));
    receipt_store.delay_appends.store(true, Ordering::SeqCst);
    let kernel = Arc::new(kernel_with_keys_and_store(
        Arc::clone(&ledger),
        91,
        92,
        Arc::clone(&receipt_store),
    ));
    let mutations = [("purchase:first", 1_u64), ("purchase:second", 2_u64)].map(
        |(purchase_id, occurred_at_unix_ms)| FindingPoolMutation {
            schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
            kind: FindingPoolMutationKind::Reserve,
            purchase_id: purchase_id.to_owned(),
            tenant_id: None,
            allocation_id: "allocation:test".to_owned(),
            allocation_envelope_sha256: "a".repeat(64),
            amount_units: "25".to_owned(),
            currency: "USD".to_owned(),
            state: FindingPoolDebitState::Reserved,
            reserved_after_units: "25".to_owned(),
            spent_after_units: "0".to_owned(),
            remaining_after_units: "75".to_owned(),
            occurred_at_unix_ms: occurred_at_unix_ms.to_string(),
            durable_admission_operation_id: None,
        },
    );
    let pending = mutations
        .iter()
        .map(|mutation| {
            kernel
                .build_finding_pool_mutation_receipt(mutation)
                .unwrap_or_else(|error| panic!("build pending pool receipt: {error}"))
        })
        .collect::<Vec<_>>();
    let expected_ids = pending
        .iter()
        .map(|receipt| receipt.id.clone())
        .collect::<Vec<_>>();
    ledger
        .outbox
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .extend(pending);

    let barrier = Arc::new(Barrier::new(3));
    let handles = (0..2)
        .map(|_| {
            let kernel = Arc::clone(&kernel);
            let ledger = Arc::clone(&ledger);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                kernel.flush_finding_pool_mutation_receipts(ledger.as_ref())
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();
    for handle in handles {
        assert!(handle.join().is_ok_and(|result| result.is_ok()));
    }

    assert_eq!(ledger.max_active_delivery_claims.load(Ordering::SeqCst), 1);
    let recorded_ids = receipt_store
        .receipts
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .map(|receipt| receipt.id.clone())
        .collect::<Vec<_>>();
    assert_eq!(recorded_ids, expected_ids);
}

#[derive(Default)]
struct CountingRuntimeTraceObserver {
    receipt_appends: AtomicUsize,
}

impl crate::RuntimeTraceObserver for CountingRuntimeTraceObserver {
    fn observe(&self, event: crate::RuntimeTraceEvent) {
        if matches!(event, crate::RuntimeTraceEvent::ReceiptAppended { .. }) {
            self.receipt_appends.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[test]
fn pool_outbox_retry_after_durable_append_does_not_duplicate_projection() {
    let ledger = Arc::new(RecordingLedger::default());
    let receipt_store = Arc::new(RecordingReceiptStore::new(
        "receipt-sink:retry-once".to_owned(),
    ));
    let mut kernel =
        kernel_with_keys_and_store(Arc::clone(&ledger), 91, 92, Arc::clone(&receipt_store));
    let trace = Arc::new(CountingRuntimeTraceObserver::default());
    kernel.set_runtime_trace_observer(trace.clone());
    ledger
        .fail_next_acknowledgement
        .store(true, Ordering::SeqCst);

    assert!(kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());
    assert!(kernel
        .flush_finding_pool_mutation_receipts(ledger.as_ref())
        .is_err());
    assert_eq!(
        receipt_store
            .receipts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );
    assert_eq!(kernel.receipt_log().receipts().len(), 1);
    assert_eq!(trace.receipt_appends.load(Ordering::SeqCst), 1);
    assert!(kernel
        .flush_finding_pool_mutation_receipts(ledger.as_ref())
        .is_ok());

    assert_eq!(
        receipt_store
            .receipts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );
    assert_eq!(kernel.receipt_log().receipts().len(), 1);
    assert_eq!(trace.receipt_appends.load(Ordering::SeqCst), 1);
    assert!(ledger
        .pending_mutation_receipts()
        .is_ok_and(|receipts| receipts.is_empty()));
}

#[test]
fn purchase_arguments_are_bounded_before_canonicalization() {
    let mut too_deep = Value::Null;
    for _ in 0..=MAX_PURCHASE_ARGUMENT_DEPTH {
        too_deep = Value::Array(vec![too_deep]);
    }
    assert!(validate_purchase_arguments(&too_deep)
        .is_err_and(|error| error.to_string().contains("nesting depth")));

    let too_many_nodes = Value::Array(vec![Value::Null; MAX_PURCHASE_ARGUMENT_NODES]);
    assert!(validate_purchase_arguments(&too_many_nodes)
        .is_err_and(|error| error.to_string().contains("node limit")));

    let too_many_bytes = Value::String("x".repeat(MAX_PURCHASE_ARGUMENT_BYTES));
    assert!(validate_purchase_arguments(&too_many_bytes)
        .is_err_and(|error| error.to_string().contains("byte limit")));
}

#[test]
fn purchase_context_carrier_is_bounded_before_hashing() {
    assert!(bounded_purchase_context_sha256("").is_err());
    assert!(
        bounded_purchase_context_sha256(&"A".repeat(MAX_PURCHASE_CONTEXT_ENCODED_BYTES + 1))
            .is_err_and(|error| error.to_string().contains("encoded byte limit"))
    );
    assert!(
        bounded_purchase_context_sha256(&"A".repeat(MAX_PURCHASE_CONTEXT_ENCODED_BYTES)).is_ok()
    );
}

#[test]
fn pool_ledger_rejects_a_second_durable_receipt_sink() {
    let ledger = Arc::new(RecordingLedger::default());
    let first_store = Arc::new(RecordingReceiptStore::new("receipt-sink:first".to_owned()));
    let _first = kernel_with_keys_and_store(Arc::clone(&ledger), 91, 92, first_store);

    let second_store = Arc::new(RecordingReceiptStore::new("receipt-sink:second".to_owned()));
    let mut second = kernel_without_receipt_store(93, 92);
    assert!(second.set_receipt_store_handle(second_store).is_ok());
    assert_eq!(
        second.set_finding_pool_ledger(ledger),
        Err(FindingPoolLedgerError::ReceiptSinkMismatch)
    );
}

#[test]
fn pool_ledger_rejects_a_second_receipt_authority_during_installation() {
    let ledger = Arc::new(RecordingLedger::default());
    let first_store = Arc::new(RecordingReceiptStore::new("receipt-sink:shared".to_owned()));
    let _first = kernel_with_keys_and_store(Arc::clone(&ledger), 91, 92, first_store);

    let second_store = Arc::new(RecordingReceiptStore::new("receipt-sink:shared".to_owned()));
    let mut second = kernel_without_receipt_store(93, 94);
    assert!(second.set_receipt_store_handle(second_store).is_ok());
    assert_eq!(
        second.set_finding_pool_ledger(ledger),
        Err(FindingPoolLedgerError::ReceiptAuthorityMismatch)
    );
}

#[test]
fn stable_pool_receipt_authority_survives_ordinary_kernel_key_rotation() {
    let ledger = Arc::new(RecordingLedger::default());
    let first_kernel = kernel_with_keys(Arc::clone(&ledger), 91, 92);
    assert!(first_kernel
        .claim_finding_pool_delivery(&purchase(), "request:test", 12_345, Some("operation:test"))
        .is_ok());

    let rotated_kernel = kernel_with_keys(Arc::clone(&ledger), 93, 92);
    assert!(rotated_kernel
        .settle_finding_pool_delivery(
            "operation:test",
            &purchase(),
            &crate::tool_outcome::SettlementDispositionV1::Capture {
                amount: MonetaryAmount {
                    units: 25,
                    currency: "USD".to_owned(),
                },
            },
        )
        .is_ok());

    let stable_key = Keypair::from_seed(&[92_u8; 32]).public_key();
    let ordinary_rotated_key = Keypair::from_seed(&[93_u8; 32]).public_key();
    let outbox = ledger
        .outbox
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(outbox.len(), 2);
    assert!(outbox
        .iter()
        .all(|receipt| receipt.kernel_key == stable_key));
    assert!(outbox
        .iter()
        .all(|receipt| receipt.kernel_key != ordinary_rotated_key));
}

#[test]
fn delivery_zero_charge_releases_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let result = kernel.settle_finding_pool_delivery(
        "operation:test",
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::ContractualZeroCharge {
            currency: "USD".to_owned(),
        },
    );
    assert!(result.is_ok());
    let Ok(decisions) = ledger.decisions.lock() else {
        panic!("test decision lock was poisoned");
    };
    assert_eq!(
        decisions.as_slice(),
        &[FindingPoolTerminalDecision::Release]
    );
    assert_eq!(
        recorded_pool_mutation(&kernel).kind,
        FindingPoolMutationKind::Release
    );
}

#[test]
fn pool_terminal_rejects_a_divergent_settlement_amount() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let result = kernel.settle_finding_pool_delivery(
        "operation:test",
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: MonetaryAmount {
                units: 24,
                currency: "USD".to_owned(),
            },
        },
    );
    assert_eq!(result, Err(FindingPoolLedgerError::TerminalConflict));
    let Ok(decisions) = ledger.decisions.lock() else {
        panic!("test decision lock was poisoned");
    };
    assert!(decisions.is_empty());
}

#[test]
fn pool_terminal_preflight_rejects_partial_capture_without_mutation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let result = kernel.require_finding_pool_delivery_disposition(
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: MonetaryAmount {
                units: 24,
                currency: "USD".to_owned(),
            },
        },
    );
    assert_eq!(result, Err(FindingPoolLedgerError::TerminalConflict));
    let Ok(decisions) = ledger.decisions.lock() else {
        panic!("test decision lock was poisoned");
    };
    assert!(decisions.is_empty());
    assert!(kernel.receipt_log().receipts().is_empty());
}

mod debit_authorities {
    use super::*;
    use chio_core_types::capability::scope::{
        ChioScope, Constraint, FindingPurchaseMarkerV1, FindingSettlementSelector, Operation,
        ToolGrant,
    };
    use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    use chio_core_types::session::{RequestId, SessionId};
    use chio_swarm_authority::finding_pool::{
        sign_finding_pool_allocation, swarm_budget_pool_sha256, FindingPoolAllocation,
        FINDING_POOL_ALLOCATION_SCHEMA_V1, FINDING_POOL_PURPOSE_V1,
    };
    use chio_swarm_authority::CHIO_SWARM_BUDGET_POOL_SCHEMA;

    const PURCHASE: &str = "purchase:debit";
    const TENANT: Option<&str> = Some("tenant:debit");

    fn pins(usage: FindingPoolDebitUse, pool_seed: u8, buyer_seed: u8) -> RecordedDebitPins {
        RecordedDebitPins {
            purchase_id: PURCHASE,
            tenant: TENANT,
            usage,
            allocation: Keypair::from_seed(&[pool_seed; 32]).public_key(),
            purchaser: Keypair::from_seed(&[buyer_seed; 32]).public_key(),
        }
    }

    #[test]
    fn recording_ledger_requires_exact_unambiguous_debit_pins() {
        use FindingPoolDebitUse::{Fresh, Historical};
        let ledger = RecordingLedger {
            debit_pins: vec![pins(Historical, 41, 42)],
            ..Default::default()
        };
        for (purchase, tenant, usage) in [
            ("purchase:other", TENANT, Historical),
            (PURCHASE, None, Historical),
            (PURCHASE, Some("tenant:other"), Historical),
            (PURCHASE, TENANT, Fresh),
        ] {
            assert!(matches!(
                ledger
                    .debit_authority_resolver()
                    .resolve_debit_authorities(purchase, tenant, usage),
                Err(FindingPoolLedgerError::ReservationMissing)
            ));
        }
        let ambiguous = RecordingLedger {
            debit_pins: vec![pins(Historical, 41, 42), pins(Historical, 43, 44)],
            ..Default::default()
        };
        assert!(matches!(
            ambiguous.resolve_debit_authorities(PURCHASE, TENANT, Historical),
            Err(FindingPoolLedgerError::ReplayConflict)
        ));
        let reused = Keypair::from_seed(&[41; 32]).public_key();
        let overlap = FindingPoolDebitAuthorities {
            allocation: reused.clone(),
            purchaser: reused,
        };
        assert!(matches!(
            overlap.role_pins(),
            Err(FindingPoolDebitError::PurchaserMismatch)
        ));
    }

    // This verifier-only fixture issues no mutation receipt and installs no ledger.
    fn debit_kernel(allocation_seed: u8) -> Result<ChioKernel, Box<dyn std::error::Error>> {
        use crate::kernel::authorities::{
            AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec,
        };
        let role = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
        let authorities = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: role(AuthorityRole::Receipt, 51),
                dispatch: role(AuthorityRole::Dispatch, 52),
                capability: role(AuthorityRole::Capability, 53),
                checkpoint: Some(role(AuthorityRole::Checkpoint, 54)),
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Checkpointing,
        )?;
        let mut kernel = ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(authorities),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: Default::default(),
                max_delegation_depth: 1,
                policy_hash: "debit-verification".to_owned(),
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
                memory_budget: MemoryBudgetConfig::defaults(),
                deadlines: HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?;
        kernel.set_finding_pool_allocation_authority(
            Keypair::from_seed(&[allocation_seed; 32]).public_key(),
        )?;
        Ok(kernel)
    }

    #[test]
    fn signed_debit_replay_binds_verified_allocation_across_rotation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use FindingPoolDebitUse::{Fresh, Historical};
        let ledger = RecordingLedger {
            debit_pins: vec![pins(Historical, 41, 42), pins(Fresh, 43, 44)],
            ..Default::default()
        };
        let kernel = debit_kernel(43)?;
        let before_rotation = debit_kernel(41)?;
        let fresh_ledger = RecordingLedger {
            debit_pins: vec![pins(Fresh, 41, 42)],
            ..Default::default()
        };
        let resolver = ledger.debit_authority_resolver();
        let original = resolver.resolve_debit_authorities(PURCHASE, TENANT, Historical)?;
        let pool_signer = RoleSigner::new(
            AuthorityRole::FindingPool,
            Arc::new(Keypair::from_seed(&[41; 32])),
        );
        let buyer = RoleSigner::new(
            AuthorityRole::Subject,
            Arc::new(Keypair::from_seed(&[42; 32])),
        );
        let pool = SwarmBudgetPool {
            schema: CHIO_SWARM_BUDGET_POOL_SCHEMA.to_owned(),
            pool_id: "pool:debit".to_owned(),
            graph_id: "graph:debit".to_owned(),
            currency: "USD".to_owned(),
            total_units: 25,
            allocations: Vec::new(),
        };
        let first = sign_finding_pool_allocation(
            FindingPoolAllocation {
                schema: FINDING_POOL_ALLOCATION_SCHEMA_V1.to_owned(),
                allocation_id: String::new(),
                ledger_domain: ledger.ledger_domain().to_owned(),
                ledger_store_binding_sha256: ledger.ledger_store_binding_sha256().to_owned(),
                pool_id: pool.pool_id.clone(),
                pool_sha256: swarm_budget_pool_sha256(&pool)?,
                graph_id: pool.graph_id.clone(),
                purpose: FINDING_POOL_PURPOSE_V1.to_owned(),
                purchaser_id: "buyer:debit".to_owned(),
                purchaser_key: original.purchaser.id(),
                currency: pool.currency.clone(),
                amount_units: "25".to_owned(),
                nonce: "nonce:first".to_owned(),
                authority: original.allocation.id(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 5_000,
            },
            &pool_signer,
        )?;
        let second = sign_finding_pool_allocation(first.body.clone(), &pool_signer)?;
        assert_ne!(first.signature, second.signature);
        assert_ne!(
            allocation_evidence_digest(&first)?,
            allocation_evidence_digest(&second)?
        );
        let mut changed = first.body.clone();
        changed.nonce = "nonce:other".to_owned();
        let third = sign_finding_pool_allocation(changed, &pool_signer)?;
        let issuer = Keypair::from_seed(&[45; 32]);
        let issuer_pin = issuer.public_key();
        let marker = FindingPurchaseMarkerV1 {
            finding_id: "a".repeat(64),
            listing_id: "listing:debit".to_owned(),
            settlement: FindingSettlementSelector::LocalReversibleHold,
        };
        let output = "c".repeat(64);
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "capability:debit".to_owned(),
                issuer: issuer_pin.id(),
                subject: original.purchaser.id(),
                scope: ChioScope {
                    grants: vec![ToolGrant {
                        server_id: "server:debit".to_owned(),
                        tool_name: "read_finding".to_owned(),
                        operations: vec![Operation::Invoke],
                        constraints: vec![
                            Constraint::RequireFindingPurchase(Box::new(marker.clone())),
                            Constraint::OutputDigestSha256(output.clone()),
                        ],
                        max_invocations: Some(1),
                        max_cost_per_invocation: Some(MonetaryAmount {
                            units: 25,
                            currency: pool.currency.clone(),
                        }),
                        max_total_cost: None,
                        dpop_required: None,
                    }],
                    ..ChioScope::default()
                },
                issued_at: 1,
                expires_at: 5,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
        )?;
        assert!(capability.verify_signature(&issuer_pin)?);
        let operation = OperationContext::new(
            SessionId::new("session:debit"),
            RequestId::new("request:debit"),
            original.purchaser.id().to_hex(),
        );
        let arguments = serde_json::json!({"finding_id":marker.finding_id});
        let context_b64 = "e30=";
        let mut initial: Option<(SignedBodyRef, String, SignedFindingPoolDebitAuthorization)> =
            None;
        for (allocation, same_statement) in [(&first, true), (&second, true), (&third, false)] {
            let digest = allocation_evidence_digest(allocation)?;
            let authorization = SignedFindingPoolDebitAuthorization::sign(
                FindingPoolDebitAuthorization {
                    schema: FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1.to_owned(),
                    purchase_id: PURCHASE.to_owned(),
                    allocation_envelope_sha256: digest.clone(),
                    purchaser_id: "buyer:debit".to_owned(),
                    purchase_context_sha256: sha256_hex(context_b64.as_bytes()),
                    capability_id: capability.id.clone(),
                    server_id: "server:debit".to_owned(),
                    tool_name: "read_finding".to_owned(),
                    arguments_sha256: sha256_hex(&canonical_json_bytes(&arguments)?),
                    expected_output_digest: output.clone(),
                    expires_at_unix_ms: "4000".to_owned(),
                },
                &buyer,
            )?;
            let mut request = FindingPoolDebitRequest {
                operation_context: &operation,
                allocation,
                pool: &pool,
                expected_allocation_envelope_sha256: &digest,
                purchaser_id: "buyer:debit",
                purchaser_authorization: &authorization,
                purchase_context: FindingPurchaseContextView {
                    marker: &marker,
                    context_b64,
                    capability: &capability,
                    server_id: "server:debit",
                    tool_name: "read_finding",
                    arguments: &arguments,
                    expected_output_digest: &output,
                },
                status_proof_b64: None,
            };
            let verify = |input: &FindingPoolDebitRequest<'_>, usage| {
                kernel.verify_finding_pool_debit_request(input, &ledger, TENANT, usage, 2_000)
            };
            if initial.is_none() {
                let fresh = before_rotation.verify_finding_pool_debit_request(
                    &request,
                    &fresh_ledger,
                    TENANT,
                    Fresh,
                    2_000,
                )?;
                assert_eq!(fresh.purchaser_key, original.purchaser);
                assert_eq!(fresh.allocation_envelope_sha256, digest);
                assert!(matches!(
                    kernel.verify_finding_pool_debit_request(
                        &request,
                        &fresh_ledger,
                        TENANT,
                        Fresh,
                        2_000
                    ),
                    Err(FindingPoolDebitError::Allocation(_))
                ));
            }
            let verified = verify(&request, Historical)?;
            assert_eq!(verified.authorization_expires_at, 4_000);
            assert_eq!(verified.purchaser_key, original.purchaser);
            assert_eq!(verified.allocation_envelope_sha256, digest);
            assert!(matches!(
                verify(&request, Fresh),
                Err(FindingPoolDebitError::Allocation(_))
            ));
            let reference = verified.allocation.body_ref;
            let binding = verified.debit_request_binding_sha256;
            if let Some((first_ref, first_binding, first_authorization)) = &initial {
                assert_eq!(*first_ref == reference, same_statement);
                assert_eq!(*first_binding == binding, same_statement);
                // A stable replay identity never authorizes a stale physical envelope.
                request.purchaser_authorization = first_authorization;
                assert!(matches!(
                    verify(&request, Historical),
                    Err(FindingPoolDebitError::PurchaserAuthorization(reason)) if reason == "authorization does not bind the debit request"
                ));
                request.purchaser_authorization = &authorization;
            } else {
                initial = Some((reference, binding, authorization.clone()));
            }
            let other_buyer = RecordingLedger {
                debit_pins: vec![pins(Historical, 41, 44)],
                ..Default::default()
            };
            assert!(matches!(
                kernel.verify_finding_pool_debit_request(
                    &request,
                    &other_buyer,
                    TENANT,
                    Historical,
                    2_000
                ),
                Err(FindingPoolDebitError::PurchaserMismatch)
            ));
            let mut tampered = authorization.clone();
            tampered.body.tool_name = "another_tool".to_owned();
            request.purchaser_authorization = &tampered;
            assert!(matches!(
                verify(&request, Historical),
                Err(FindingPoolDebitError::PurchaserAuthorization(reason)) if reason == "signature is invalid"
            ));
        }
        Ok(())
    }
}
