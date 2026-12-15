use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use chio_core::capability::scope::MonetaryAmount;
use chio_core::crypto::{AuthorityRole, Keypair, PublicKey, RoleKeyResolver};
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
    allocation: std::sync::OnceLock<Result<RecordedAllocation, FindingPoolLedgerError>>,
    deliveries: Mutex<RecordedDeliveries>,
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
    purchase_lookups: AtomicUsize,
    floor_calls: AtomicUsize,
    claim_attempts: AtomicUsize,
}

struct RecordedAllocation {
    id: String,
    reference: SignedBodyRef,
    envelope_sha256: String,
}

#[derive(Default)]
struct RecordedDeliveries {
    claims: Vec<AuthorizedFindingPoolClaim>,
    terminals: Vec<AuthorizedFindingPoolTerminal>,
    // In-process responses produced only by a successful settle under this lock.
    settlements: Vec<FindingPoolDebitReceipt>,
    // Same live fixture only. Never consumed by startup lookup.
    signed: Vec<LiveMutation>,
}

struct LiveMutation {
    mutation: FindingPoolMutation,
    pin: PublicKey,
    receipt_id: String,
    bytes: Vec<u8>,
}

impl LiveMutation {
    fn verify(&self, receipt: &ChioReceipt) -> Result<(), FindingPoolLedgerError> {
        let mismatch =
            || FindingPoolLedgerError::Receipt("test mutation evidence differs".to_owned());
        let metadata = receipt
            .metadata
            .as_ref()
            .and_then(|v| v.get("finding_pool_mutation"))
            .ok_or_else(mismatch)?;
        if self.receipt_id != receipt.id
            || self.bytes != canonical_json_bytes(receipt).map_err(|_| mismatch())?
            || receipt.tenant_id != self.mutation.tenant_id
            || receipt.capability_id != self.mutation.allocation_envelope_sha256
            || receipt.tool_name != "finding_pool_mutation"
            || receipt.tool_server != "chio-kernel"
            || !matches!(
                receipt.decision.as_ref(),
                Some(chio_core_types::receipt::decision::Decision::Allow)
            )
            || receipt.timestamp
                != self
                    .mutation
                    .occurred_at_unix_ms
                    .parse::<u64>()
                    .map_err(|_| mismatch())?
                    / 1_000
            || receipt.content_hash
                != sha256_hex(&canonical_json_bytes(&self.mutation).map_err(|_| mismatch())?)
            || serde_json::from_value::<FindingPoolMutation>(metadata.clone())
                .map_err(|_| mismatch())?
                != self.mutation
            || !pool_mutation_signature_verifies(receipt, &self.pin)
        {
            return Err(mismatch());
        }
        Ok(())
    }
}

/// Pool mutation receipts are signed under their own wrapper schema, never
/// the ordinary receipt schema that `ChioReceipt::verify_signature` checks.
fn pool_mutation_signature_verifies(receipt: &ChioReceipt, pin: &PublicKey) -> bool {
    receipt.signer == pin.id()
        && chio_core::crypto::verify_wrapped(
            pin,
            chio_core::receipt::body::CHIO_FINDING_POOL_MUTATION_RECEIPT_SCHEMA,
            &chio_core::receipt::signing::ChioReceiptSigningBody::from(&receipt.body()),
            &receipt.signature,
        )
        .is_ok()
}

impl RecordingLedger {
    fn recorded_allocation(&self) -> Result<&RecordedAllocation, FindingPoolLedgerError> {
        self.allocation
            .get_or_init(|| {
                debit_authorities::recording_allocation(self, "nonce:first")
                    .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    fn deliveries(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, RecordedDeliveries>, FindingPoolLedgerError> {
        self.deliveries.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test delivery lock was poisoned".to_owned())
        })
    }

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

    fn signed_delivery(
        &self,
        mutation: FindingPoolMutation,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(LiveMutation, ChioReceipt), FindingPoolLedgerError> {
        let pin = self
            .receipt_authority
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage("test authority lock was poisoned".to_owned())
            })?
            .clone()
            .ok_or(FindingPoolLedgerError::ReceiptAuthorityMissing)?;
        let receipt = self.prepare_attestation(mutation.clone(), attestor)?;
        let signed = LiveMutation {
            mutation,
            pin,
            receipt_id: receipt.id.clone(),
            bytes: canonical_json_bytes(&receipt)
                .map_err(|e| FindingPoolLedgerError::Receipt(e.to_string()))?,
        };
        signed.verify(&receipt)?;
        Ok((signed, receipt))
    }

    fn verify_live_mutation(
        &self,
        history: &RecordedDeliveries,
        expected: &FindingPoolMutation,
    ) -> Result<(), FindingPoolLedgerError> {
        let mismatch =
            || FindingPoolLedgerError::Receipt("missing or ambiguous live mutation".to_owned());
        let mut signed = history
            .signed
            .iter()
            .filter(|entry| &entry.mutation == expected);
        let evidence = signed.next().ok_or_else(mismatch)?;
        let outbox = self.outbox.lock().map_err(|_| mismatch())?;
        let mut receipts = outbox
            .iter()
            .filter(|receipt| receipt.id == evidence.receipt_id);
        let receipt = receipts.next().ok_or_else(mismatch)?;
        if receipts.next().is_some() || signed.next().is_some() {
            return Err(mismatch());
        }
        evidence.verify(receipt)
    }

    fn prepare_attestation(
        &self,
        mutation: FindingPoolMutation,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<ChioReceipt, FindingPoolLedgerError> {
        let receipt = attestor(&mutation)?;
        let Ok(receipt_authority) = self.receipt_authority.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test receipt authority lock was poisoned".to_owned(),
            ));
        };
        match receipt_authority.as_ref() {
            // Index correspondence only. This cannot authenticate a CR-6 mutation.
            Some(authority) if authority.id() != receipt.signer => {
                return Err(FindingPoolLedgerError::Receipt(
                    "finding pool mutation receipt authority changed".to_owned(),
                ));
            }
            Some(_) => {}
            None => return Err(FindingPoolLedgerError::ReceiptAuthorityMissing),
        }
        Ok(receipt)
    }

    fn store_attestation(
        &self,
        mutation: FindingPoolMutation,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let receipt = self.prepare_attestation(mutation, attestor)?;
        let Ok(mut outbox) = self.outbox.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test outbox lock was poisoned".to_owned(),
            ));
        };
        outbox.push(receipt);
        Ok(())
    }
}

fn claim_mutation(
    claim: &AuthorizedFindingPoolClaim,
    allocation: &RecordedAllocation,
) -> FindingPoolMutation {
    FindingPoolMutation {
        schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
        kind: FindingPoolMutationKind::Claim,
        purchase_id: claim.purchase_id().to_owned(),
        tenant_id: claim.tenant_id().map(str::to_owned),
        allocation_id: allocation.id.clone(),
        allocation_envelope_sha256: allocation.envelope_sha256.clone(),
        amount_units: claim.amount_units().to_string(),
        currency: claim.currency().to_owned(),
        state: FindingPoolDebitState::Reserved,
        reserved_after_units: claim.amount_units().to_string(),
        spent_after_units: "0".to_owned(),
        remaining_after_units: "75".to_owned(),
        occurred_at_unix_ms: claim.claimed_at_unix_ms().to_string(),
        durable_admission_operation_id: Some(claim.durable_admission_operation_id().to_owned()),
    }
}

fn matches_claim(
    claim: &AuthorizedFindingPoolClaim,
    terminal: &AuthorizedFindingPoolTerminal,
) -> bool {
    claim.durable_admission_operation_id() == terminal.durable_admission_operation_id()
        && claim.purchase_id() == terminal.purchase_id()
        && claim.tenant_id() == terminal.tenant_id()
        && claim.allocation_body_ref() == terminal.allocation_body_ref()
        && claim.finding_id() == terminal.finding_id()
        && claim.listing_id() == terminal.listing_id()
        && claim.reservation_id() == terminal.reservation_id()
        && claim.authoritative_payment_operation_id()
            == terminal.authoritative_payment_operation_id()
        && claim.accepted_bid_envelope_sha256() == terminal.accepted_bid_envelope_sha256()
        && claim.venue_admission_envelope_sha256() == terminal.venue_admission_envelope_sha256()
        && claim.amount_units() == terminal.amount_units()
        && claim.currency() == terminal.currency()
}

fn settlement_mutation(
    terminal: &AuthorizedFindingPoolTerminal,
    allocation: &RecordedAllocation,
) -> FindingPoolMutation {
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
    FindingPoolMutation {
        schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
        kind,
        purchase_id: terminal.purchase_id().to_owned(),
        tenant_id: terminal.tenant_id().map(str::to_owned),
        allocation_id: allocation.id.clone(),
        allocation_envelope_sha256: allocation.envelope_sha256.clone(),
        amount_units: terminal.amount_units().to_string(),
        currency: terminal.currency().to_owned(),
        state,
        reserved_after_units: "0".to_owned(),
        spent_after_units: spent_after.to_string(),
        remaining_after_units: remaining_after.to_string(),
        occurred_at_unix_ms: terminal.occurred_at_unix_ms().to_string(),
        durable_admission_operation_id: Some(terminal.durable_admission_operation_id().to_owned()),
    }
}

fn settlement_response(
    terminal: &AuthorizedFindingPoolTerminal,
    allocation: &RecordedAllocation,
    mutation: &FindingPoolMutation,
) -> FindingPoolDebitReceipt {
    let finalized = terminal.decision() == FindingPoolTerminalDecision::Finalize;
    FindingPoolDebitReceipt {
        purchase_id: terminal.purchase_id().to_owned(),
        allocation_id: allocation.id.clone(),
        allocation_body_ref: allocation.reference,
        amount_units: terminal.amount_units(),
        currency: terminal.currency().to_owned(),
        state: mutation.state,
        reserved_after_units: 0,
        spent_after_units: if finalized {
            terminal.amount_units()
        } else {
            0
        },
        remaining_after_units: if finalized { 75 } else { 100 },
        replayed: false,
    }
}

impl FindingPoolLedger for RecordingLedger {
    fn contains_purchase(&self, _purchase_id: &str) -> Result<bool, FindingPoolLedgerError> {
        self.purchase_lookups.fetch_add(1, Ordering::SeqCst);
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
        self.claim_attempts.fetch_add(1, Ordering::SeqCst);
        let mut history = self.deliveries()?;
        let allocation = self.recorded_allocation()?;
        if claim.allocation_body_ref() != allocation.reference {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        let Ok(mut claims) = self.claims.lock() else {
            return Err(FindingPoolLedgerError::Storage(
                "test claim lock was poisoned".to_owned(),
            ));
        };
        let mut active = self.active_claim_operations.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
        })?;
        let (evidence, receipt) =
            self.signed_delivery(claim_mutation(claim, allocation), attestor)?;
        let mut outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        claims.push((
            claim.purchase_id().to_owned(),
            claim.claimed_at_unix_ms(),
            claim.tenant_id().map(str::to_owned),
        ));
        if !active
            .iter()
            .any(|id| id == claim.durable_admission_operation_id())
        {
            active.push(claim.durable_admission_operation_id().to_owned());
        }
        history.claims.push(claim.clone());
        history.signed.push(evidence);
        outbox.push(receipt);
        Ok(())
    }

    fn release_claimed_before_dispatch(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let _writer = self.deliveries()?;
        let allocation = self.recorded_allocation()?;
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
                allocation_id: allocation.id.clone(),
                allocation_envelope_sha256: allocation.envelope_sha256.clone(),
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
        let _writer = self.deliveries()?;
        let allocation = self.recorded_allocation()?;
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
                allocation_id: allocation.id.clone(),
                allocation_envelope_sha256: allocation.envelope_sha256.clone(),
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

    fn lookup_delivery_terminal(
        &self,
        expected: &FindingPoolTerminalBinding<'_>,
    ) -> Result<FindingPoolTerminalState, FindingPoolLedgerError> {
        // The caller verifies the delivery receipt independently. Its content ID
        // is not an operation ID and it cannot prove a ledger mutation.
        let operation_id = expected.durable_admission_operation_id;
        let admission = expected.receipt.metadata.as_ref().and_then(|metadata| {
            metadata.get(crate::admission_operation::ADMISSION_RECEIPT_METADATA_KEY)
        });
        if expected.receipt.tenant_id.as_deref() != expected.tenant_id
            || admission.is_some_and(|metadata| {
                metadata
                    .get("operation_id")
                    .and_then(serde_json::Value::as_str)
                    != Some(operation_id)
            })
        {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }

        let history = self.deliveries()?;
        let mut claims = history.claims.iter().filter(|claim| {
            claim.durable_admission_operation_id() == operation_id
                || claim.purchase_id() == expected.purchase_id
        });
        let claim = claims
            .next()
            .ok_or(FindingPoolLedgerError::ReservationMissing)?;
        if claims.next().is_some()
            || claim.durable_admission_operation_id() != expected.durable_admission_operation_id
            || claim.purchase_id() != expected.purchase_id
            || claim.allocation_body_ref() != expected.allocation_body_ref
            || claim.tenant_id() != expected.tenant_id
            || claim.finding_id() != expected.finding_id
            || claim.listing_id() != expected.listing_id
            || claim.reservation_id() != expected.reservation_id
            || claim.authoritative_payment_operation_id()
                != expected.authoritative_payment_operation_id
            || claim.accepted_bid_envelope_sha256() != expected.accepted_bid_envelope_sha256
            || claim.venue_admission_envelope_sha256() != expected.venue_admission_envelope_sha256
            || claim.amount_units() != expected.amount_units
            || claim.currency() != expected.currency
        {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        let mut terminals = history.terminals.iter().filter(|terminal| {
            terminal.durable_admission_operation_id() == operation_id
                || terminal.purchase_id() == expected.purchase_id
        });
        if let Some(terminal) = terminals.next() {
            if terminals.next().is_some()
                || terminal.durable_admission_operation_id()
                    != expected.durable_admission_operation_id
                || terminal.purchase_id() != expected.purchase_id
                || terminal.allocation_body_ref() != expected.allocation_body_ref
                || terminal.tenant_id() != expected.tenant_id
                || terminal.finding_id() != expected.finding_id
                || terminal.listing_id() != expected.listing_id
                || terminal.reservation_id() != expected.reservation_id
                || terminal.authoritative_payment_operation_id()
                    != expected.authoritative_payment_operation_id
                || terminal.accepted_bid_envelope_sha256() != expected.accepted_bid_envelope_sha256
                || terminal.venue_admission_envelope_sha256()
                    != expected.venue_admission_envelope_sha256
                || terminal.amount_units() != expected.amount_units
                || terminal.currency() != expected.currency
                || terminal.decision() != expected.decision
            {
                return Err(FindingPoolLedgerError::TerminalConflict);
            }
        } else if !self
            .active_claim_operations
            .lock()
            .map_err(|_| {
                FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
            })?
            .iter()
            .any(|active| active == operation_id)
        {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }

        // Neither matching recorded terms nor an indexed outbox signer proves
        // the claim or terminal was signed under the dedicated CR-6 schema.
        Err(FindingPoolLedgerError::Receipt(
            "recording ledger lacks authenticated CR-6 mutation evidence".to_owned(),
        ))
    }

    fn settle(
        &self,
        terminal: &AuthorizedFindingPoolTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let mut history = self.deliveries()?;
        let op = terminal.durable_admission_operation_id();
        let purchase = terminal.purchase_id();
        let mut claims = history.claims.iter().filter(|claim| {
            claim.durable_admission_operation_id() == op || claim.purchase_id() == purchase
        });
        let claim = claims
            .next()
            .ok_or(FindingPoolLedgerError::ReservationMissing)?;
        if claims.next().is_some() || !matches_claim(claim, terminal) {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        let allocation = self
            .allocation
            .get()
            .ok_or(FindingPoolLedgerError::ReservationMissing)?
            .as_ref()
            .map_err(Clone::clone)?;
        if terminal.allocation_body_ref() != allocation.reference {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        self.verify_live_mutation(&history, &claim_mutation(claim, allocation))?;
        let mut prior = history.terminals.iter().filter(|saved| {
            saved.durable_admission_operation_id() == op || saved.purchase_id() == purchase
        });
        let mut responses = history
            .settlements
            .iter()
            .filter(|saved| saved.purchase_id == purchase);
        if let Some(saved) = prior.next() {
            if prior.next().is_some()
                || !matches_claim(claim, saved)
                || saved.decision() != terminal.decision()
            {
                return Err(FindingPoolLedgerError::TerminalConflict);
            }
            let mutation = settlement_mutation(saved, allocation);
            self.verify_live_mutation(&history, &mutation)?;
            let response = responses
                .next()
                .ok_or(FindingPoolLedgerError::TerminalConflict)?;
            if responses.next().is_some()
                || *response != settlement_response(saved, allocation, &mutation)
            {
                return Err(FindingPoolLedgerError::TerminalConflict);
            }
            return Ok(FindingPoolDebitReceipt {
                replayed: true,
                ..response.clone()
            });
        }
        let mut active = self.active_claim_operations.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test active claim lock was poisoned".to_owned())
        })?;
        if responses.next().is_some() || !active.iter().any(|id| id == op) {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }

        // Only an exact pending claim can observe time. Publish the maximum
        // and the signed mutation together under the same writer lock.
        let mut committed = terminal.clone();
        committed.occurred_at_unix_ms = terminal
            .occurred_at_unix_ms()
            .max(self.trusted_time_high_water_unix_ms.load(Ordering::SeqCst));
        let mutation = settlement_mutation(&committed, allocation);
        let response = settlement_response(&committed, allocation, &mutation);
        let (evidence, receipt) = self.signed_delivery(mutation, attestor)?;
        let mut decisions = self.decisions.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test decision lock was poisoned".to_owned())
        })?;
        let mut outbox = self.outbox.lock().map_err(|_| {
            FindingPoolLedgerError::Storage("test outbox lock was poisoned".to_owned())
        })?;
        self.trusted_time_high_water_unix_ms
            .store(committed.occurred_at_unix_ms(), Ordering::SeqCst);
        decisions.push(committed.decision());
        active.retain(|id| id != op);
        history.terminals.push(committed);
        history.settlements.push(response.clone());
        history.signed.push(evidence);
        outbox.push(receipt);
        Ok(response)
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
        self.floor_calls.fetch_add(1, Ordering::SeqCst);
        let _writer = self.deliveries()?;
        Ok(self
            .trusted_time_high_water_unix_ms
            .fetch_max(observed_unix_ms, Ordering::SeqCst)
            .max(observed_unix_ms))
    }

    fn observe_expired_debit(
        &self,
        _purchase_id: &str,
        _observed_unix_ms: u64,
    ) -> Result<bool, FindingPoolLedgerError> {
        // contains_purchase is a fixture stub, not authoritative debit storage.
        Err(FindingPoolLedgerError::Storage(
            "recording ledger has no qualified expired debit history".to_owned(),
        ))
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
    funding::install(&mut kernel, funding::Mandate::LocalDelivery);
    assert!(kernel.set_receipt_store_handle(receipt_store).is_ok());
    assert!(kernel.set_finding_pool_ledger(ledger).is_ok());
    kernel
}

fn finding_market_config(
    kernel_key_seed: u8,
    pool_authority_seed: u8,
    policy_hash: &str,
    retention_config: Option<crate::RetentionConfig>,
) -> KernelConfig {
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    // Ordinary slots rotate with the kernel seed; the FindingPool slot is the
    // independent pool mutation receipt authority.
    let role = |role, seed: u8, salt: u8| {
        let mut bytes = [seed; 32];
        bytes[0] = salt;
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&bytes)))
    };
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role(AuthorityRole::Receipt, kernel_key_seed, kernel_key_seed),
            dispatch: role(AuthorityRole::Dispatch, kernel_key_seed, 2),
            capability: role(AuthorityRole::Capability, kernel_key_seed, 3),
            checkpoint: Some(role(AuthorityRole::Checkpoint, kernel_key_seed, 4)),
            finding_pool: Some(RoleSigner::new(
                AuthorityRole::FindingPool,
                Arc::new(Keypair::from_seed(&[pool_authority_seed; 32])),
            )),
            exempt_dsse: None,
        },
        AuthorityProfile::CheckpointingFindingMarket,
    )
    .unwrap_or_else(|error| panic!("install finding market test slots: {error}"));
    KernelConfig {
        authorities: Arc::new(authorities),
        verify_only_keys: Default::default(),
        capability_issuers: Default::default(),
        capability_trust_roots: Default::default(),
        max_delegation_depth: 1,
        policy_hash: policy_hash.to_owned(),
        allow_sampling: false,
        allow_sampling_tool_use: false,
        allow_elicitation: false,
        max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: false,
        allow_ephemeral_receipt_log: true,
        allow_ephemeral_revocation_store: true,
        checkpoint_batch_size: DEFAULT_CHECKPOINT_BATCH_SIZE,
        retention_config,
        memory_budget: MemoryBudgetConfig::defaults(),
        deadlines: HotPathDeadlineConfig::default(),
    }
}

fn finding_market_kernel(config: KernelConfig) -> ChioKernel {
    ChioKernel::new_with_clock(config, chio_test_support::clock::clock())
        .unwrap_or_else(|error| panic!("construct finding market test kernel: {error}"))
}

fn kernel_without_receipt_store(kernel_key_seed: u8, pool_authority_seed: u8) -> ChioKernel {
    finding_market_kernel(finding_market_config(
        kernel_key_seed,
        pool_authority_seed,
        "finding-pool-terminal-test",
        None,
    ))
}

#[test]
fn finding_pool_rejects_unqualified_retention_archive() {
    let ledger = Arc::new(RecordingLedger::default());
    let sink_id = format!("receipt-sink:{:p}", Arc::as_ptr(&ledger));
    let mut kernel = finding_market_kernel(finding_market_config(
        93,
        94,
        "finding-pool-retention-test",
        Some(crate::RetentionConfig::default()),
    ));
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
        payer_key_hex: Keypair::from_seed(&[42; 32]).public_key().to_text(),
        reservation_id: "reservation:test".to_owned(),
        purchase_intent_id: "purchase:test".to_owned(),
        authoritative_payment_operation_id: "payment:test".to_owned(),
        accepted_bid_envelope_sha256: "e".repeat(64),
        venue_admission_envelope_sha256: "f".repeat(64),
        status_proof: None,
    }
}

fn pool_mutation_from_receipt(kernel: &ChioKernel, receipt: &ChioReceipt) -> FindingPoolMutation {
    let pin = kernel
        .authority_snapshot()
        .resolve(AuthorityRole::FindingPool, &receipt.signer)
        .unwrap_or_else(|| panic!("pool mutation receipt must name the FindingPool slot"));
    assert!(pool_mutation_signature_verifies(receipt, &pin));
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
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        pool_mutation_from_receipt(kernel, &receipts[0]).kind,
        FindingPoolMutationKind::Claim
    );
    pool_mutation_from_receipt(kernel, &receipts[1])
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
        pool_mutation_from_receipt(&kernel, &receipt)
            .tenant_id
            .as_deref(),
        Some("tenant-recovery")
    );
}

#[test]
fn pool_allocation_authority_rejects_non_ml_dsa_keys_before_configuration() {
    let mut kernel = kernel_without_receipt_store(91, 92);
    let mut p256_bytes = [0_u8; 65];
    p256_bytes[0] = 0x04;
    assert!(matches!(
        PublicKey::from_bytes(&p256_bytes),
        Err(chio_core::Error::InvalidPublicKey(detail))
            if detail.ends_with("ML-DSA-87 public key, got 65 bytes")
    ));
    assert!(matches!(
        PublicKey::from_bytes(&[1_u8; 32]),
        Err(chio_core::Error::InvalidPublicKey(detail))
            if detail.ends_with("ML-DSA-87 public key, got 32 bytes")
    ));
    assert_eq!(kernel.finding_pool_allocation_authority(), None);

    let valid = Keypair::from_seed(&[93; 32]).public_key();
    assert_eq!(
        kernel.set_finding_pool_allocation_authority(valid.clone()),
        Ok(())
    );
    assert_eq!(kernel.finding_pool_allocation_authority(), Some(&valid));
}

#[test]
fn delivery_capture_finalizes_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
        .is_ok());
    let result = kernel.settle_finding_pool_delivery(
        &funding::admitted_caller().bind(None, "operation:test"),
        "operation:test",
        None,
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: MonetaryAmount {
                units: 25,
                currency: "USD".to_owned(),
            },
        },
        &funding::buyer(),
    );
    assert!(result.is_ok_and(|applied| applied));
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
fn pool_funding_refuses_a_caller_bound_to_another_operation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let admitted = funding::admitted_caller();
    // A binding for another operation or tenant, and a matching binding for
    // an operation the original funding mandate does not name.
    for (binding, operation) in [
        (admitted.bind(None, "operation:other"), "operation:test"),
        (
            admitted.bind(Some("tenant-A"), "operation:test"),
            "operation:test",
        ),
        (admitted.bind(None, "operation:other"), "operation:other"),
    ] {
        assert_eq!(
            kernel.claim_finding_pool_delivery(
                crate::finding_purchase::FindingBuyer {
                    binding: &binding,
                    key: &funding::buyer()
                },
                &purchase(),
                None,
                12_345,
                Some(operation),
                || panic!("a foreign operation must refuse before renewal"),
            ),
            Err(FindingPoolLedgerError::PoolBindingConflict)
        );
    }
    assert_eq!(ledger.claim_attempts.load(Ordering::SeqCst), 0);
}

#[test]
fn delivery_terminal_uses_the_persisted_nondecreasing_time_floor() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
        .is_ok());
    let future_floor = crate::kernel::current_unix_timestamp_ms() + 60_000;
    assert_eq!(
        ledger.advance_trusted_time_floor(future_floor),
        Ok(future_floor)
    );
    assert!(kernel
        .settle_finding_pool_delivery(
            &funding::admitted_caller().bind(None, "operation:test"),
            "operation:test",
            None,
            &purchase(),
            &crate::tool_outcome::SettlementDispositionV1::Capture {
                amount: MonetaryAmount {
                    units: 25,
                    currency: "USD".to_owned(),
                },
            },
            &funding::buyer(),
        )
        .is_ok_and(|applied| applied));
    assert_eq!(
        recorded_pool_mutation(&kernel).occurred_at_unix_ms,
        future_floor.to_string()
    );
}

#[test]
fn recording_ledger_rejects_unsupported_expired_debit_without_observation() {
    let ledger = RecordingLedger::default();
    assert!(matches!(
        ledger.observe_expired_debit("purchase:test", 50_000),
        Err(FindingPoolLedgerError::Storage(reason))
            if reason == "recording ledger has no qualified expired debit history"
    ));
    assert_eq!(
        ledger
            .trusted_time_high_water_unix_ms
            .load(Ordering::SeqCst),
        0
    );
}

#[test]
fn live_terminal_exact_retry_preserves_floor_evidence_and_decision(
) -> Result<(), Box<dyn std::error::Error>> {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    kernel.claim_finding_pool_delivery(
        crate::finding_purchase::FindingBuyer {
            binding: &funding::admitted_caller().bind(None, "operation:test"),
            key: &funding::buyer(),
        },
        &purchase(),
        None,
        12_345,
        Some("operation:test"),
        funding::renewal(&kernel, funding::Mandate::LocalDelivery),
    )?;
    assert!(kernel.settle_finding_pool_delivery(
        &funding::admitted_caller().bind(None, "operation:test"),
        "operation:test",
        None,
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: purchase().accepted_price
        },
        &funding::buyer(),
    )?);
    let (mut retry, mut expected) = {
        let history = ledger.deliveries()?;
        let [terminal] = history.terminals.as_slice() else {
            return Err("expected one terminal".into());
        };
        let [response] = history.settlements.as_slice() else {
            return Err("expected one settlement".into());
        };
        (terminal.clone(), response.clone())
    };
    let floor = || {
        ledger
            .trusted_time_high_water_unix_ms
            .load(Ordering::SeqCst)
    };
    let original = retry.occurred_at_unix_ms();
    assert_eq!(floor(), original);
    assert!(!expected.replayed);
    expected.replayed = true;
    retry.occurred_at_unix_ms = original.checked_add(1).ok_or("time overflow")?;
    let must_not_sign = |_: &FindingPoolMutation| -> Result<ChioReceipt, FindingPoolLedgerError> {
        panic!("retry must never request another attestation")
    };
    let outbox_bytes =
        || canonical_json_bytes(&*ledger.outbox.lock().unwrap_or_else(|e| e.into_inner()));
    let before = outbox_bytes()?;
    assert_eq!(ledger.settle(&retry, &must_not_sign)?, expected);
    assert_eq!(
        RecordingLedger::default().settle(&retry, &must_not_sign),
        Err(FindingPoolLedgerError::ReservationMissing)
    );
    let mut conflict = retry.clone();
    conflict.decision = FindingPoolTerminalDecision::Release;
    assert_eq!(
        ledger.settle(&conflict, &must_not_sign),
        Err(FindingPoolLedgerError::TerminalConflict)
    );
    conflict = retry.clone();
    conflict.tenant_id = Some("tenant:other".to_owned());
    assert_eq!(
        ledger.settle(&conflict, &must_not_sign),
        Err(FindingPoolLedgerError::TerminalConflict)
    );
    assert_eq!(outbox_bytes()?, before);
    assert_eq!(floor(), original);
    {
        let history = ledger.deliveries()?;
        assert_eq!(history.signed.len(), 2);
        assert_eq!(history.terminals.len(), 1);
        assert_eq!(history.settlements.len(), 1);
        assert_eq!(
            ledger
                .decisions
                .lock()
                .map_err(|_| "decision lock")?
                .as_slice(),
            &[FindingPoolTerminalDecision::Finalize]
        );
    }
    {
        let mut outbox = ledger.outbox.lock().map_err(|_| "outbox lock")?;
        let [claim, terminal] = outbox.as_mut_slice() else {
            return Err("expected two signed mutations".into());
        };
        terminal.signature = claim.signature.clone();
    }
    assert!(matches!(
        ledger.settle(&retry, &must_not_sign),
        Err(FindingPoolLedgerError::Receipt(_))
    ));
    ledger
        .outbox
        .lock()
        .map_err(|_| "outbox lock")?
        .pop()
        .ok_or("missing terminal")?;
    assert!(matches!(
        ledger.settle(&retry, &must_not_sign),
        Err(FindingPoolLedgerError::Receipt(_))
    ));
    assert_eq!(floor(), original);
    Ok(())
}

fn assert_no_claim_effects(
    kernel: &ChioKernel,
    ledger: &RecordingLedger,
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(ledger.claim_attempts.load(Ordering::SeqCst), 0);
    assert!(ledger.claims.lock().map_err(|_| "claim lock")?.is_empty());
    assert!(ledger
        .list_claimed_admission_operations(None, 1)?
        .is_empty());
    assert!(ledger.outbox.lock().map_err(|_| "outbox lock")?.is_empty());
    assert!(ledger
        .acknowledged
        .lock()
        .map_err(|_| "ack lock")?
        .is_empty());
    assert!(kernel.receipt_log().is_empty());
    let history = ledger.deliveries()?;
    assert!(history.claims.is_empty());
    assert!(history.signed.is_empty());
    assert!(history.terminals.is_empty());
    assert!(history.settlements.is_empty());
    Ok(())
}

#[test]
fn pool_claim_rejects_wrong_buyer_before_lookup_renewal_or_floor(
) -> Result<(), Box<dyn std::error::Error>> {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    // Neither the allocation signer nor another buyer owns the purchase.
    for seed in [41, 44] {
        let other = Keypair::from_seed(&[seed; 32]).public_key();
        assert_eq!(
            kernel.claim_finding_pool_delivery(
                crate::finding_purchase::FindingBuyer {
                    binding: &funding::admitted_caller().bind(None, "operation:test"),
                    key: &other
                },
                &purchase(),
                None,
                12_345,
                Some("operation:test"),
                || panic!("wrong caller reached renewal"),
            ),
            Err(FindingPoolLedgerError::PoolBindingConflict),
        );
        assert_eq!(ledger.purchase_lookups.load(Ordering::SeqCst), 0);
        assert_eq!(ledger.floor_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            ledger
                .trusted_time_high_water_unix_ms
                .load(Ordering::SeqCst),
            0
        );
        assert_no_claim_effects(&kernel, &ledger)?;
    }
    Ok(())
}

#[test]
fn pool_claim_rechecks_after_lookup_and_immediately_before_claim(
) -> Result<(), Box<dyn std::error::Error>> {
    for refuse_at in [1_usize, 2] {
        let ledger = Arc::new(RecordingLedger::default());
        let kernel = kernel_with_ledger(Arc::clone(&ledger));
        let mut renew = funding::renewal(&kernel, funding::Mandate::LocalDelivery);
        let mut observations = Vec::new();
        let refused = FindingPoolLedgerError::Storage(format!("renewal {refuse_at} refused"));
        let result = kernel.claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer(),
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            || {
                observations.push((
                    ledger.purchase_lookups.load(Ordering::SeqCst),
                    ledger.floor_calls.load(Ordering::SeqCst),
                    ledger
                        .trusted_time_high_water_unix_ms
                        .load(Ordering::SeqCst),
                    ledger.claim_attempts.load(Ordering::SeqCst),
                ));
                renew()?;
                if observations.len() == refuse_at {
                    return Err(refused.clone());
                }
                Ok(())
            },
        );
        assert_eq!(result, Err(refused));
        let ordered = [(1, 0, 0, 0), (1, 1, 12_345, 0)];
        assert_eq!(observations.as_slice(), &ordered[..refuse_at]);
        assert_eq!(ledger.floor_calls.load(Ordering::SeqCst), refuse_at - 1);
        assert_eq!(
            ledger
                .trusted_time_high_water_unix_ms
                .load(Ordering::SeqCst),
            if refuse_at == 1 { 0 } else { 12_345 },
        );
        assert_no_claim_effects(&kernel, &ledger)?;
    }
    Ok(())
}

#[test]
fn pool_claim_after_callback_refusal_preserves_the_signed_claim_without_dispatch(
) -> Result<(), Box<dyn std::error::Error>> {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let mut renew = funding::renewal(&kernel, funding::Mandate::LocalDelivery);
    let mut observed = Vec::new();
    let refused = FindingPoolLedgerError::Storage("freshness lost after claim".into());
    let result = kernel.claim_finding_pool_delivery(
        crate::finding_purchase::FindingBuyer {
            binding: &funding::admitted_caller().bind(None, "operation:test"),
            key: &funding::buyer(),
        },
        &purchase(),
        None,
        12_345,
        Some("operation:test"),
        || {
            renew()?;
            let attempts = ledger.claim_attempts.load(Ordering::SeqCst);
            observed.push(attempts);
            if attempts != 0 {
                return Err(refused.clone());
            }
            Ok(())
        },
    );
    assert_eq!(result, Err(refused));
    assert_eq!(observed, [0, 0, 1]);
    assert_eq!(ledger.pending_mutation_receipts()?.len(), 1);
    assert_eq!(ledger.claim_attempts.load(Ordering::SeqCst), 1);
    assert!(ledger
        .acknowledged
        .lock()
        .map_err(|_| "ack lock")?
        .is_empty());
    Ok(())
}

#[test]
fn pool_settlement_rejects_wrong_buyer_without_altering_the_signed_claim(
) -> Result<(), Box<dyn std::error::Error>> {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    let mut renew = funding::renewal(&kernel, funding::Mandate::LocalDelivery);
    let mut renewals = 0;
    kernel.claim_finding_pool_delivery(
        crate::finding_purchase::FindingBuyer {
            binding: &funding::admitted_caller().bind(None, "operation:test"),
            key: &funding::buyer(),
        },
        &purchase(),
        None,
        12_345,
        Some("operation:test"),
        || {
            renewals += 1;
            renew()
        },
    )?;
    assert_eq!(renewals, 3);
    assert_eq!(ledger.claim_attempts.load(Ordering::SeqCst), 1);
    let before = ledger.pending_mutation_receipts()?;
    assert_eq!(before.len(), 1);
    let other = Keypair::from_seed(&[44; 32]).public_key();
    let result = kernel.settle_finding_pool_delivery(
        &funding::admitted_caller().bind(None, "operation:test"),
        "operation:test",
        None,
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: purchase().accepted_price,
        },
        &other,
    );
    assert_eq!(result, Err(FindingPoolLedgerError::PoolBindingConflict));
    assert_eq!(
        ledger
            .trusted_time_high_water_unix_ms
            .load(Ordering::SeqCst),
        12_345
    );
    assert_eq!(
        canonical_json_bytes(&ledger.pending_mutation_receipts()?)?,
        canonical_json_bytes(&before)?
    );
    assert!(kernel.receipt_log().is_empty());
    let history = ledger.deliveries()?;
    assert_eq!(history.claims.len(), 1);
    assert_eq!(history.signed.len(), 1);
    assert!(history.terminals.is_empty());
    assert!(history.settlements.is_empty());
    Ok(())
}

#[test]
fn dispatch_claims_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        pool_mutation_from_receipt(&kernel, &pending[0]).kind,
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
    let mut kernel = kernel_without_receipt_store(91, 92);
    funding::install(&mut kernel, funding::Mandate::TenantDelivery);
    let sink_id = format!("receipt-sink:{:p}", Arc::as_ptr(&ledger));
    assert!(kernel
        .set_receipt_store_handle(Arc::new(RecordingReceiptStore::new(sink_id)))
        .is_ok());
    assert!(kernel.set_finding_pool_ledger(ledger.clone()).is_ok());
    let _tenant_scope =
        kernel.scope_receipt_tenant_id_for_request("request:test", Some("tenant-A".to_owned()));
    let _thread_scope = crate::kernel::scope_receipt_tenant_id(None);
    let tenant = kernel.receipt_tenant_id_for_request(Some("request:test"));
    assert_eq!(tenant.as_deref(), Some("tenant-A"));
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(tenant.as_deref(), "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            tenant.as_deref(),
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::TenantDelivery),
        )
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        pool_mutation_from_receipt(&kernel, &receipts[1]).occurred_at_unix_ms,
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        pool_mutation_from_receipt(&kernel, &receipts[1]).occurred_at_unix_ms,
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        pool_mutation_from_receipt(&kernel, &receipts[1]).occurred_at_unix_ms,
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
        kernel.claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            None,
            || panic!("a missing durable operation must refuse before renewal"),
        ),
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
fn pool_ledger_is_refused_without_a_finding_pool_signer() {
    use crate::kernel::authorities::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec};
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    let ledger = Arc::new(RecordingLedger::default());
    let role = |role, salt: u8| {
        let mut bytes = [91; 32];
        bytes[0] = salt;
        RoleSigner::new(role, Arc::new(Keypair::from_seed(&bytes)))
    };
    let authorities = KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: role(AuthorityRole::Receipt, 1),
            dispatch: role(AuthorityRole::Dispatch, 2),
            capability: role(AuthorityRole::Capability, 3),
            checkpoint: Some(role(AuthorityRole::Checkpoint, 4)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )
    .unwrap_or_else(|error| panic!("install test slots without a pool signer: {error}"));
    let mut config = finding_market_config(91, 92, "finding-pool-terminal-test", None);
    config.authorities = Arc::new(authorities);
    let mut kernel = finding_market_kernel(config);
    assert!(kernel
        .set_receipt_store_handle(Arc::new(RecordingReceiptStore::new(
            "receipt-sink:no-pool-signer".to_owned(),
        )))
        .is_ok());

    assert_eq!(
        kernel.set_finding_pool_ledger(ledger.clone()),
        Err(FindingPoolLedgerError::ReceiptAuthorityMissing)
    );
    assert!(ledger
        .claims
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&first_kernel, funding::Mandate::LocalDelivery),
        )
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&producer, funding::Mandate::LocalDelivery),
        )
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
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
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&first_kernel, funding::Mandate::LocalDelivery),
        )
        .is_ok());

    let rotated_kernel = kernel_with_keys(Arc::clone(&ledger), 93, 92);
    assert!(rotated_kernel
        .settle_finding_pool_delivery(
            &funding::admitted_caller().bind(None, "operation:test"),
            "operation:test",
            None,
            &purchase(),
            &crate::tool_outcome::SettlementDispositionV1::Capture {
                amount: MonetaryAmount {
                    units: 25,
                    currency: "USD".to_owned(),
                },
            },
            &funding::buyer(),
        )
        .is_ok_and(|applied| applied));

    let stable_key = Keypair::from_seed(&[92_u8; 32]).public_key().id();
    let ordinary_rotated_key = Keypair::from_seed(&[93_u8; 32]).public_key().id();
    let outbox = ledger
        .outbox
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(outbox.len(), 2);
    assert!(outbox.iter().all(|receipt| receipt.signer == stable_key));
    assert!(outbox
        .iter()
        .all(|receipt| receipt.signer != ordinary_rotated_key));
}

#[test]
fn delivery_zero_charge_releases_the_configured_pool_reservation() {
    let ledger = Arc::new(RecordingLedger::default());
    let kernel = kernel_with_ledger(Arc::clone(&ledger));
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
        .is_ok());
    let result = kernel.settle_finding_pool_delivery(
        &funding::admitted_caller().bind(None, "operation:test"),
        "operation:test",
        None,
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::ContractualZeroCharge {
            currency: "USD".to_owned(),
        },
        &funding::buyer(),
    );
    assert!(result.is_ok_and(|applied| applied));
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
    assert!(kernel
        .claim_finding_pool_delivery(
            crate::finding_purchase::FindingBuyer {
                binding: &funding::admitted_caller().bind(None, "operation:test"),
                key: &funding::buyer()
            },
            &purchase(),
            None,
            12_345,
            Some("operation:test"),
            funding::renewal(&kernel, funding::Mandate::LocalDelivery),
        )
        .is_ok());
    let result = kernel.settle_finding_pool_delivery(
        &funding::admitted_caller().bind(None, "operation:test"),
        "operation:test",
        None,
        &purchase(),
        &crate::tool_outcome::SettlementDispositionV1::Capture {
            amount: MonetaryAmount {
                units: 24,
                currency: "USD".to_owned(),
            },
        },
        &funding::buyer(),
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

    pub(super) fn signed_allocation(
        domain: &str,
        store: &str,
        original: &FindingPoolDebitAuthorities,
        pool_signer: &RoleSigner,
        nonce: &str,
    ) -> Result<(SwarmBudgetPool, SignedFindingPoolAllocation), Box<dyn std::error::Error>> {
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
                ledger_domain: domain.to_owned(),
                ledger_store_binding_sha256: store.to_owned(),
                pool_id: pool.pool_id.clone(),
                pool_sha256: swarm_budget_pool_sha256(&pool)?,
                graph_id: pool.graph_id.clone(),
                purpose: FINDING_POOL_PURPOSE_V1.to_owned(),
                purchaser_id: "buyer:debit".to_owned(),
                purchaser_key: original.purchaser.id(),
                currency: pool.currency.clone(),
                amount_units: "25".to_owned(),
                nonce: nonce.to_owned(),
                authority: original.allocation.id(),
                issued_at_unix_ms: 1_000,
                expires_at_unix_ms: 5_000,
            },
            pool_signer,
        )?;
        Ok((pool, first))
    }

    // A stable, verified allocation for this in-memory ledger's response fields.
    // It is not evidence of funding or of an authenticated mutation.
    pub(super) fn recording_allocation(
        ledger: &RecordingLedger,
        nonce: &str,
    ) -> Result<RecordedAllocation, Box<dyn std::error::Error>> {
        let pins = FindingPoolDebitAuthorities {
            allocation: Keypair::from_seed(&[41; 32]).public_key(),
            purchaser: Keypair::from_seed(&[42; 32]).public_key(),
        };
        let signer = RoleSigner::new(
            AuthorityRole::FindingPool,
            Arc::new(Keypair::from_seed(&[41; 32])),
        );
        let (pool, envelope) = signed_allocation(
            ledger.ledger_domain(),
            ledger.ledger_store_binding_sha256(),
            &pins,
            &signer,
            nonce,
        )?;
        let verified = verify_finding_pool_allocation(
            &envelope,
            &pool,
            &pins.role_pins()?,
            ledger.ledger_domain(),
            ledger.ledger_store_binding_sha256(),
            2_000,
        )?;
        assert_eq!(verified.purchaser_key, pins.purchaser.id());
        Ok(RecordedAllocation {
            id: verified.allocation_id,
            reference: verified.body_ref,
            envelope_sha256: allocation_evidence_digest(&envelope)?,
        })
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
        let (pool, first) = signed_allocation(
            ledger.ledger_domain(),
            ledger.ledger_store_binding_sha256(),
            &original,
            &pool_signer,
            "nonce:first",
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
            // Owned by this iteration so the stale envelope borrows nothing from `initial`.
            let stale_authorization = initial
                .as_ref()
                .map(|(_, _, authorization)| authorization.clone());
            let mut request = FindingPoolDebitRequest {
                operation_context: &operation,
                allocation,
                pool: &pool,
                expected_allocation_envelope_sha256: &digest,
                purchaser_id: "buyer:debit",
                purchaser_authorization: &authorization,
                purchase_context: FindingPurchaseContextView {
                    caller_subject: original.purchaser.id(),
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
            if let (Some((first_ref, first_binding, _)), Some(first_authorization)) =
                (&initial, &stale_authorization)
            {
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

#[test]
fn delivery_lookup_refuses_unproven_mutations_without_advancing_state(
) -> Result<(), Box<dyn std::error::Error>> {
    use chio_core_types::crypto::{AuthorityRole, RoleSigner};
    use chio_core_types::receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        kinds::{BoundaryClass, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel},
    };
    use chio_kernel_core::{sign_receipt, ReceiptSigner};

    let ledger = RecordingLedger::default();
    let purchase = purchase();
    let operation = "operation:test";
    let tenant = "tenant:test";
    let key = Keypair::from_seed(&[61; 32]);
    let pin = key.public_key();
    let role = RoleSigner::new(AuthorityRole::Receipt, Arc::new(key));
    let signer = ReceiptSigner::new(&role).map_err(|error| format!("{error:?}"))?;
    // Ordinary delivery evidence only. Never enroll this key for pool mutations.
    let delivery = |id: &str| -> Result<ChioReceipt, Box<dyn std::error::Error>> {
        let content = br#"{"ok":true}"#;
        let receipt = sign_receipt(
            ChioReceiptBody {
                id: "request:test".to_owned(),
                timestamp: 1_710_000_000,
                capability_id: "capability:test".to_owned(),
                tool_server: "server:test".to_owned(),
                tool_name: "read_finding".to_owned(),
                action: ToolCallAction::from_parameters(
                    serde_json::json!({"finding_id":purchase.finding_id}),
                )?,
                decision: Some(Decision::Allow),
                receipt_kind: ReceiptKind::MediatedDecision,
                boundary_class: BoundaryClass::Prevent,
                observation_outcome: None,
                tool_origin: ToolOrigin::CallerExecuted,
                redaction_mode: RedactionMode::None,
                actor_chain: Vec::new(),
                content_hash: sha256_hex(content),
                policy_hash: sha256_hex(b"policy"),
                evidence: Vec::new(),
                metadata: Some(serde_json::json!({"admission_operation":{"operation_id":id}})),
                trust_level: TrustLevel::Mediated,
                tenant_id: Some(tenant.to_owned()),
                signer: pin.id(),
                subject: None,
            },
            &signer,
            content,
        )
        .map_err(|error| format!("{error:?}"))?;
        assert!(receipt.verify_signature(&pin)?);
        Ok(receipt)
    };
    let receipt = delivery(operation)?;
    let wrong_receipt = delivery("operation:other")?;
    // Signed fixture evidence only, never a provider funding decision.
    let original = debit_authorities::recording_allocation(&ledger, "nonce:first")?;
    let repeated = debit_authorities::recording_allocation(&ledger, "nonce:first")?;
    let changed = debit_authorities::recording_allocation(&ledger, "nonce:other")?;
    assert_ne!(original.envelope_sha256, repeated.envelope_sha256);
    assert_eq!(original.reference, repeated.reference);
    assert_ne!(original.reference, changed.reference);
    let mut expected = FindingPoolTerminalBinding {
        allocation_body_ref: repeated.reference,
        durable_admission_operation_id: operation,
        purchase_id: &purchase.purchase_intent_id,
        finding_id: &purchase.finding_id,
        listing_id: &purchase.listing_id,
        reservation_id: &purchase.reservation_id,
        authoritative_payment_operation_id: &purchase.authoritative_payment_operation_id,
        accepted_bid_envelope_sha256: &purchase.accepted_bid_envelope_sha256,
        venue_admission_envelope_sha256: &purchase.venue_admission_envelope_sha256,
        tenant_id: Some(tenant),
        amount_units: purchase.accepted_price.units,
        currency: &purchase.accepted_price.currency,
        decision: FindingPoolTerminalDecision::Finalize,
        receipt: &receipt,
    };
    let lookup =
        |binding: &FindingPoolTerminalBinding<'_>| ledger.lookup_delivery_terminal(binding);
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::ReservationMissing)
    ));
    // Seed retained coordinates independently from the lookup, without minting
    // a mutation attestation or performing a transition.
    let claim = AuthorizedFindingPoolClaim {
        allocation_body_ref: original.reference,
        purchase_id: "purchase:test".to_owned(),
        tenant_id: Some("tenant:test".to_owned()),
        finding_id: "b".repeat(64),
        listing_id: "listing:test".to_owned(),
        reservation_id: "reservation:test".to_owned(),
        authoritative_payment_operation_id: "payment:test".to_owned(),
        accepted_bid_envelope_sha256: "e".repeat(64),
        venue_admission_envelope_sha256: "f".repeat(64),
        amount_units: 25,
        currency: "USD".to_owned(),
        claimed_at_unix_ms: 123,
        durable_admission_operation_id: "operation:test".to_owned(),
    };
    ledger.deliveries()?.claims.push(claim.clone());
    ledger
        .active_claim_operations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(operation.to_owned());
    let held = |result| {
        matches!(result, Err(FindingPoolLedgerError::Receipt(reason))
            if reason == "recording ledger lacks authenticated CR-6 mutation evidence")
    };
    assert!(held(lookup(&expected)));
    expected.allocation_body_ref = changed.reference;
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    expected.allocation_body_ref = repeated.reference;
    expected.receipt = &wrong_receipt;
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    expected.receipt = &receipt;
    expected.tenant_id = None;
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    expected.tenant_id = Some(tenant);
    expected.amount_units = 24;
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    expected.amount_units = 25;
    ledger
        .deliveries()?
        .terminals
        .push(AuthorizedFindingPoolTerminal {
            allocation_body_ref: changed.reference,
            durable_admission_operation_id: claim.durable_admission_operation_id,
            purchase_id: claim.purchase_id,
            tenant_id: claim.tenant_id,
            finding_id: claim.finding_id,
            listing_id: claim.listing_id,
            reservation_id: claim.reservation_id,
            authoritative_payment_operation_id: claim.authoritative_payment_operation_id,
            accepted_bid_envelope_sha256: claim.accepted_bid_envelope_sha256,
            venue_admission_envelope_sha256: claim.venue_admission_envelope_sha256,
            amount_units: claim.amount_units,
            currency: claim.currency,
            decision: FindingPoolTerminalDecision::Finalize,
            occurred_at_unix_ms: 124,
        });
    ledger.clear_active_claim_operations();
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    {
        let mut history = ledger.deliveries()?;
        let [terminal] = history.terminals.as_mut_slice() else {
            return Err("expected one retained delivery terminal".into());
        };
        terminal.allocation_body_ref = original.reference;
    }
    assert!(held(lookup(&expected)));
    expected.decision = FindingPoolTerminalDecision::Release;
    assert!(matches!(
        lookup(&expected),
        Err(FindingPoolLedgerError::TerminalConflict)
    ));
    assert_eq!(
        ledger
            .trusted_time_high_water_unix_ms
            .load(Ordering::SeqCst),
        0
    );
    assert!(ledger
        .decisions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty());
    assert!(ledger.pending_mutation_receipts()?.is_empty());
    assert!(ledger.allocation.get().is_none());
    assert_eq!(ledger.deliveries()?.claims.len(), 1);
    assert_eq!(ledger.deliveries()?.terminals.len(), 1);
    Ok(())
}

// An immutable original funding enrollment for one test invocation. It does
// not implement purchase admission, payment capture or mutation attestation.
pub(crate) mod funding {
    use super::*;
    use crate::finding_denial::{FindingDenial, FindingDenialCode};
    use crate::finding_purchase::{
        FindingCallerBinding, FindingPoolFunding, FindingPurchaseVerifier, PurchaseSubjectUse,
        VerifiedFindingPurchase,
    };
    use crate::ToolCallRequest;
    use base64::Engine as _;
    use chio_core_types::capability::attenuation::scope_hash;
    use chio_core_types::capability::features::CapabilityNegotiation;
    use chio_core_types::capability::scope::{
        ChioScope, Constraint, FindingPurchaseMarkerV1, FindingSettlementSelector, Operation,
        ToolGrant,
    };
    use chio_core_types::capability::token::{CapabilityToken, CapabilityTokenBody};
    use chio_core_types::crypto::{AuthorityRole, KeyId, RoleSigner};
    use chio_core_types::receipt::lineage::VerifiedExport;
    use chio_kernel_core::{
        verify_capability_full, FixedClock, NoopBudgetRegistry, VerifiedCapability,
    };

    const DOMAIN: &str = "ledger:test-recording";
    const STORE: &str = "abababababababababababababababababababababababababababababababab";

    pub(crate) enum Mandate {
        LocalDelivery,
        TenantDelivery,
        StartupOutbox,
    }

    // This pin belongs to the test host. The allocation and payment text
    // corroborate it but cannot select it.
    pub(crate) fn buyer() -> PublicKey {
        Keypair::from_seed(&[42; 32]).public_key()
    }

    struct CallerProof {
        usage: PurchaseSubjectUse,
        authorization: VerifiedExport<FindingPoolDebitAuthorization>,
    }

    struct Enrollment {
        purchase: VerifiedFindingPurchase,
        operation: &'static str,
        tenant: Option<&'static str>,
        reference: SignedBodyRef,
        allocation_digest: String,
        buyer: PublicKey,
        caller: Option<CallerProof>,
    }

    // The test buyer commits to this exact invocation and funding mandate
    // in its signed debit authorization. This carrier cannot admit a purchase.
    fn caller_context_hash(
        enrolled: &Enrollment,
        request: &ToolCallRequest,
    ) -> Result<String, FindingDenial> {
        let bytes = canonical_json_bytes(&(
            enrolled.tenant,
            enrolled.operation,
            &enrolled.purchase,
            request,
        ))
        .map_err(|_| FindingDenial::carrier_invalid("invalid fixture caller context"))?;
        bounded_purchase_context_sha256(&base64::engine::general_purpose::STANDARD.encode(bytes))
            .map_err(|_| FindingDenial::carrier_invalid("oversize fixture caller context"))
    }

    struct Verifier(Option<Enrollment>);

    impl Mandate {
        fn coordinates(self) -> (&'static str, Option<&'static str>) {
            match self {
                Self::LocalDelivery => ("operation:test", None),
                Self::TenantDelivery => ("operation:test", Some("tenant-A")),
                Self::StartupOutbox => ("operation:startup-outbox", None),
            }
        }
    }

    /// The enrolled buyer's fully verified admission. Pool tests bind it to
    /// the durable operation and tenant under test.
    pub(crate) struct AdmittedCaller {
        request: ToolCallRequest,
        admission: VerifiedCapability,
    }

    impl AdmittedCaller {
        pub(crate) fn bind<'a>(
            &'a self,
            tenant_id: Option<&'a str>,
            durable_operation_id: &'a str,
        ) -> FindingCallerBinding<'a> {
            FindingCallerBinding {
                request: &self.request,
                tenant_id,
                durable_operation_id,
                admission: &self.admission,
            }
        }
    }

    pub(crate) fn admitted_caller() -> AdmittedCaller {
        let (request, admission) = signed_request(&purchase(), &buyer(), 4)
            .unwrap_or_else(|error| panic!("admit test caller: {error}"));
        AdmittedCaller { request, admission }
    }

    // Standalone ledger tests recheck the same installed funding mandate.
    // This callback grants no host admission or live dispatch authority.
    pub(crate) fn renewal(
        kernel: &ChioKernel,
        mandate: Mandate,
    ) -> impl FnMut() -> Result<(), FindingPoolLedgerError> + '_ {
        let (operation, tenant) = mandate.coordinates();
        let caller = buyer();
        let admitted = admitted_caller();
        let purchase = purchase();
        let original = kernel.verified_finding_pool_funding(
            &admitted.bind(tenant, operation),
            &purchase,
            &caller,
        );
        move || {
            let expected = original.as_ref().map_err(Clone::clone)?;
            match kernel.verified_finding_pool_funding(
                &admitted.bind(tenant, operation),
                &purchase,
                &caller,
            )? {
                renewed @ FindingPoolFunding::Pool { .. } if &renewed == expected => Ok(()),
                _ => Err(FindingPoolLedgerError::PoolBindingConflict),
            }
        }
    }

    fn enroll(mandate: Mandate) -> Result<Verifier, Box<dyn std::error::Error>> {
        let (operation, tenant) = mandate.coordinates();
        let pins = FindingPoolDebitAuthorities {
            allocation: Keypair::from_seed(&[41; 32]).public_key(),
            purchaser: buyer(),
        };
        let signer = RoleSigner::new(
            AuthorityRole::FindingPool,
            Arc::new(Keypair::from_seed(&[41; 32])),
        );
        let (pool, allocation) =
            debit_authorities::signed_allocation(DOMAIN, STORE, &pins, &signer, "nonce:first")?;
        let verified = verify_finding_pool_allocation(
            &allocation,
            &pool,
            &pins.role_pins()?,
            DOMAIN,
            STORE,
            2_000,
        )?;
        let purchase = purchase();
        if verified.purchaser_key != pins.purchaser.id()
            || purchase.payer_key_hex != pins.purchaser.to_text()
            || verified.currency != purchase.accepted_price.currency
            || verified.amount_units != purchase.accepted_price.units
        {
            return Err("funding enrollment conflicts with the signed allocation".into());
        }
        Ok(Verifier(Some(Enrollment {
            purchase,
            operation,
            tenant,
            reference: verified.body_ref,
            allocation_digest: allocation_evidence_digest(&allocation)?,
            buyer: pins.purchaser,
            // Standalone ledger tests have no admitted invocation.
            caller: None,
        })))
    }

    pub(crate) fn install(kernel: &mut ChioKernel, mandate: Mandate) {
        let verifier =
            enroll(mandate).unwrap_or_else(|error| panic!("enroll test funding: {error}"));
        kernel.set_finding_purchase_verifier(Arc::new(verifier));
    }

    impl FindingPurchaseVerifier for Verifier {
        fn resolve_caller(
            &self,
            binding: &FindingCallerBinding<'_>,
            usage: PurchaseSubjectUse,
        ) -> Result<PublicKey, FindingDenial> {
            let enrolled = self
                .0
                .as_ref()
                .ok_or_else(|| FindingDenial::unavailable("missing funding enrollment"))?;
            let proof = enrolled
                .caller
                .as_ref()
                .filter(|proof| proof.usage == usage)
                .ok_or_else(|| FindingDenial::unavailable("missing original caller proof"))?;
            let request = binding.request;
            let subject = enrolled.buyer.id();
            if binding.tenant_id != enrolled.tenant
                || binding.durable_operation_id != enrolled.operation
            {
                return Err(FindingDenial::binding_mismatch("caller mandate differs"));
            }
            if proof.authorization.signer() != &subject
                || binding.admission.subject() != subject
                || request.capability.subject != subject
                || request.agent_id != subject.to_hex()
                || enrolled.purchase.payer_key_hex != enrolled.buyer.to_text()
            {
                return Err(FindingDenial::authority_invalid(
                    "caller is not the enrolled buyer",
                ));
            }
            if !binding
                .admission
                .matches_verified_token_body(&request.capability)
            {
                return Err(FindingDenial::unavailable(
                    "no matching full capability admission",
                ));
            }
            let signed = proof.authorization.body();
            if signed.schema != FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1
                || signed.purchase_id != enrolled.purchase.purchase_intent_id
                || signed.allocation_envelope_sha256 != enrolled.allocation_digest
                || signed.capability_id != request.capability.id
                || signed.server_id != request.server_id
                || signed.tool_name != request.tool_name
                || signed.expected_output_digest != enrolled.purchase.payload_sha256
                || signed.purchase_context_sha256 != caller_context_hash(enrolled, request)?
            {
                return Err(FindingDenial::binding_mismatch(
                    "signed caller context differs",
                ));
            }
            Ok(enrolled.buyer.clone())
        }

        fn verify_funding(
            &self,
            binding: &FindingCallerBinding<'_>,
            purchase: &VerifiedFindingPurchase,
            caller: &PublicKey,
        ) -> Result<FindingPoolFunding, FindingDenial> {
            let enrolled = self
                .0
                .as_ref()
                .ok_or_else(|| FindingDenial::unavailable("missing funding enrollment"))?;
            if caller.id() != enrolled.buyer.id() || caller.as_bytes() != enrolled.buyer.as_bytes()
            {
                return Err(FindingDenial::authority_invalid("wrong funding caller key"));
            }
            if purchase != &enrolled.purchase
                || binding.durable_operation_id != enrolled.operation
                || binding.tenant_id != enrolled.tenant
            {
                return Err(FindingDenial::binding_mismatch("funding mandate differs"));
            }
            Ok(FindingPoolFunding::Pool {
                ledger_domain: DOMAIN.to_owned(),
                ledger_store_binding_sha256: STORE.to_owned(),
                allocation_body_ref: enrolled.reference,
            })
        }

        fn verify_purchase(
            &self,
            _: &FindingCallerBinding<'_>,
            _: &FindingPurchaseContextView<'_>,
        ) -> Result<VerifiedFindingPurchase, FindingDenial> {
            Err(FindingDenial::unavailable(
                "funding fixture cannot verify purchases",
            ))
        }

        fn resolve_purchase_subject(
            &self,
            _: &FindingCallerBinding<'_>,
            _: &VerifiedFindingPurchase,
            _: PurchaseSubjectUse,
        ) -> Result<PublicKey, FindingDenial> {
            Err(FindingDenial::unavailable(
                "funding fixture cannot resolve subjects",
            ))
        }

        fn verify_purchase_admission(
            &self,
            _: &FindingCallerBinding<'_>,
            _: &FindingPurchaseContextView<'_>,
            _: &VerifiedFindingPurchase,
            _: u64,
        ) -> Result<(), FindingDenial> {
            Err(FindingDenial::unavailable(
                "funding fixture cannot admit purchases",
            ))
        }

        fn mark_capture_pending(
            &self,
            _: &FindingCallerBinding<'_>,
            _: &VerifiedFindingPurchase,
            _: u64,
        ) -> Result<(), FindingDenial> {
            Err(FindingDenial::unavailable(
                "funding fixture cannot capture payments",
            ))
        }
    }

    // The issuer policy is fixed before signing. These credentials exercise
    // resolution only. No dispatch or payment proof is installed.
    fn signed_request(
        purchase: &VerifiedFindingPurchase,
        subject: &PublicKey,
        expires_at: u64,
    ) -> Result<(ToolCallRequest, VerifiedCapability), Box<dyn std::error::Error>> {
        let issuer = Keypair::from_seed(&[45; 32]);
        let issuer_id = issuer.public_key().id();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, issuer.public_key()),
            (AuthorityRole::Subject, subject.clone()),
            (
                AuthorityRole::FindingPool,
                Keypair::from_seed(&[41; 32]).public_key(),
            ),
        ])?;
        let marker = FindingPurchaseMarkerV1 {
            finding_id: purchase.finding_id.clone(),
            listing_id: purchase.listing_id.clone(),
            settlement: FindingSettlementSelector::LocalReversibleHold,
        };
        let scope = ChioScope {
            grants: vec![ToolGrant {
                server_id: "server:test".into(),
                tool_name: "read_finding".into(),
                operations: vec![Operation::Invoke],
                constraints: vec![
                    Constraint::RequireFindingPurchase(Box::new(marker)),
                    Constraint::OutputDigestSha256(purchase.payload_sha256.clone()),
                ],
                max_invocations: Some(1),
                max_cost_per_invocation: Some(purchase.accepted_price.clone()),
                max_total_cost: Some(purchase.accepted_price.clone()),
                dpop_required: Some(true),
            }],
            ..ChioScope::default()
        };
        let root = scope_hash(&scope)?;
        let trusted_root = |id: &KeyId| (*id == issuer_id).then(|| root.clone());
        let capability = CapabilityToken::sign(
            CapabilityTokenBody {
                id: "capability:test".into(),
                issuer: issuer_id,
                subject: subject.id(),
                scope,
                issued_at: 1,
                expires_at,
                delegation_chain: Vec::new(),
                aggregate_invocation_budget: None,
            },
            &RoleSigner::new(AuthorityRole::Capability, Arc::new(issuer)),
        )?;
        let admission = verify_capability_full(
            &capability,
            &keys,
            &FixedClock::new(2),
            &CapabilityNegotiation::t1_default(),
            &trusted_root,
            &mut NoopBudgetRegistry,
        )
        .map_err(|error| format!("verify enrolled capability {error:?}"))?;
        let request = ToolCallRequest {
            request_id: "request:test".into(),
            capability,
            tool_name: "read_finding".into(),
            server_id: "server:test".into(),
            agent_id: subject.id().to_hex(),
            arguments: serde_json::json!({"finding_id": purchase.finding_id}),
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
        };
        Ok((request, admission))
    }

    fn enrolled_caller(
        usage: PurchaseSubjectUse,
    ) -> Result<(Verifier, ToolCallRequest, VerifiedCapability), Box<dyn std::error::Error>> {
        let mut verifier = enroll(Mandate::TenantDelivery)?;
        let enrolled = verifier.0.as_mut().ok_or("missing fixture mandate")?;
        let (request, admission) = signed_request(&enrolled.purchase, &enrolled.buyer, 5)?;
        let authorization = SignedFindingPoolDebitAuthorization::sign(
            FindingPoolDebitAuthorization {
                schema: FINDING_POOL_DEBIT_AUTHORIZATION_SCHEMA_V1.into(),
                purchase_id: enrolled.purchase.purchase_intent_id.clone(),
                allocation_envelope_sha256: enrolled.allocation_digest.clone(),
                purchaser_id: "buyer:debit".into(),
                purchase_context_sha256: caller_context_hash(enrolled, &request)?,
                capability_id: request.capability.id.clone(),
                server_id: request.server_id.clone(),
                tool_name: request.tool_name.clone(),
                arguments_sha256: sha256_hex(&canonical_json_bytes(&request.arguments)?),
                expected_output_digest: enrolled.purchase.payload_sha256.clone(),
                expires_at_unix_ms: "4000".into(),
            },
            &RoleSigner::new(
                AuthorityRole::Subject,
                Arc::new(Keypair::from_seed(&[42; 32])),
            ),
        )?
        .verify(&DisjointRoleKeys::from_pins([(
            AuthorityRole::Subject,
            enrolled.buyer.clone(),
        )])?)?;
        enrolled.caller = Some(CallerProof {
            usage,
            authorization,
        });
        Ok((verifier, request, admission))
    }

    #[test]
    fn caller_requires_exact_signed_request_and_original_mandate(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use PurchaseSubjectUse::{Fresh, Historical};
        for (usage, other) in [(Fresh, Historical), (Historical, Fresh)] {
            let (mut verifier, request, admission) = enrolled_caller(usage)?;
            let original = FindingCallerBinding {
                request: &request,
                tenant_id: Some("tenant-A"),
                durable_operation_id: "operation:test",
                admission: &admission,
            };
            assert_eq!(
                verifier.resolve_caller(&original, usage)?.as_bytes(),
                buyer().as_bytes()
            );
            for result in [
                verifier.resolve_caller(&original, other),
                Verifier(None).resolve_caller(&original, usage),
                enroll(Mandate::TenantDelivery)?.resolve_caller(&original, usage),
            ] {
                assert!(
                    matches!(result, Err(error) if error.code() == FindingDenialCode::Unavailable)
                );
            }
            let mut changed_id = request.clone();
            changed_id.request_id.push_str("-other");
            let mut changed_args = request.clone();
            changed_args.arguments = serde_json::json!({"finding_id": "other"});
            let mut changed_signature = request.clone();
            let (other_request, _) = signed_request(&purchase(), &buyer(), 4)?;
            changed_signature.capability.signature = other_request.capability.signature;
            assert!(admission.matches_verified_token_body(&changed_signature.capability));
            for mismatch in [
                FindingCallerBinding {
                    tenant_id: None,
                    ..original
                },
                FindingCallerBinding {
                    tenant_id: Some("tenant-B"),
                    ..original
                },
                FindingCallerBinding {
                    durable_operation_id: "operation:other",
                    ..original
                },
                FindingCallerBinding {
                    request: &changed_id,
                    ..original
                },
                FindingCallerBinding {
                    request: &changed_args,
                    ..original
                },
                FindingCallerBinding {
                    request: &changed_signature,
                    ..original
                },
            ] {
                assert!(matches!(verifier.resolve_caller(&mismatch, usage),
                    Err(error) if error.code() == FindingDenialCode::BindingMismatch));
            }
            // Even with the same purchase ID, substituting the enrolled
            // purchase evidence must invalidate the original buyer proof.
            let enrollment = verifier.0.as_mut().ok_or("missing enrollment")?;
            enrollment.purchase.accepted_bid_envelope_sha256 = "0".repeat(64);
            assert!(matches!(verifier.resolve_caller(&original, usage),
                Err(error) if error.code() == FindingDenialCode::BindingMismatch));
        }
        Ok(())
    }

    #[test]
    fn caller_refuses_local_only_wrong_body_and_other_authenticated_subject(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let usage = PurchaseSubjectUse::Fresh;
        let (verifier, request, admission) = enrolled_caller(usage)?;
        let local = chio_kernel_core::verify_capability(
            &request.capability,
            &DisjointRoleKeys::from_pins([(
                AuthorityRole::Capability,
                Keypair::from_seed(&[45; 32]).public_key(),
            )])?,
            &FixedClock::new(2),
        )
        .map_err(|error| format!("local capability verification {error:?}"))?;
        let (_, changed) = signed_request(&purchase(), &buyer(), 4)?;
        assert_eq!(changed.id(), admission.id());
        assert_eq!(changed.subject(), admission.subject());
        let resolve = |request: &ToolCallRequest, admission: &VerifiedCapability| {
            verifier.resolve_caller(
                &FindingCallerBinding {
                    request,
                    tenant_id: Some("tenant-A"),
                    durable_operation_id: "operation:test",
                    admission,
                },
                usage,
            )
        };
        for proof in [&local, &changed] {
            assert!(matches!(resolve(&request, proof),
                Err(error) if error.code() == FindingDenialCode::Unavailable));
        }
        let wrong_key = Keypair::from_seed(&[44; 32]).public_key();
        let (crossed, wrong) = signed_request(&purchase(), &wrong_key, 5)?;
        assert!(wrong.matches_verified_token_body(&crossed.capability));
        for result in [resolve(&request, &wrong), resolve(&crossed, &wrong)] {
            assert!(
                matches!(result, Err(error) if error.code() == FindingDenialCode::AuthorityInvalid)
            );
        }
        Ok(())
    }

    #[test]
    fn funding_requires_the_enrolled_purchase_operation_and_tenant(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let original = purchase();
        let ledger = RecordingLedger::default();
        let expected = FindingPoolFunding::Pool {
            ledger_domain: ledger.ledger_domain().to_owned(),
            ledger_store_binding_sha256: ledger.ledger_store_binding_sha256().to_owned(),
            allocation_body_ref: ledger.recorded_allocation()?.reference,
        };
        let verifier = enroll(Mandate::TenantDelivery)?;
        let caller = buyer();
        let admitted = admitted_caller();
        let lookup = |purchase: &VerifiedFindingPurchase, operation: &str, tenant| {
            verifier.verify_funding(&admitted.bind(tenant, operation), purchase, &caller)
        };
        assert_eq!(
            lookup(&original, "operation:test", Some("tenant-A")),
            Ok(expected.clone())
        );
        assert_eq!(
            enroll(Mandate::StartupOutbox)?.verify_funding(
                &admitted.bind(None, "operation:startup-outbox"),
                &original,
                &caller,
            ),
            Ok(expected.clone())
        );
        assert_eq!(
            enroll(Mandate::LocalDelivery)?.verify_funding(
                &admitted.bind(None, "operation:test"),
                &original,
                &caller
            ),
            Ok(expected)
        );
        let mut changed = original.clone();
        changed.venue_admission_envelope_sha256 = "0".repeat(64);
        let mut other_purchase = original.clone();
        other_purchase.purchase_intent_id = "purchase:other".to_owned();
        let mut other_amount = original.clone();
        other_amount.accepted_price.units += 1;
        let mut other_payer = original.clone();
        other_payer.payer_key_hex = Keypair::from_seed(&[44; 32]).public_key().to_text();
        for result in [
            lookup(&original, "operation:test", None),
            lookup(&original, "operation:test", Some("tenant-B")),
            lookup(&original, "operation:startup-outbox", Some("tenant-A")),
            lookup(&changed, "operation:test", Some("tenant-A")),
            lookup(&other_purchase, "operation:test", Some("tenant-A")),
            lookup(&other_amount, "operation:test", Some("tenant-A")),
            lookup(&other_payer, "operation:test", Some("tenant-A")),
        ] {
            assert!(
                matches!(result, Err(error) if error.code() == FindingDenialCode::BindingMismatch)
            );
        }
        for seed in [41, 44] {
            let wrong = Keypair::from_seed(&[seed; 32]).public_key();
            assert!(matches!(
                verifier.verify_funding(
                    &admitted.bind(Some("tenant-A"), "operation:test"),
                    &original,
                    &wrong
                ),
                Err(error) if error.code() == FindingDenialCode::AuthorityInvalid
            ));
        }
        assert!(matches!(Verifier(None).verify_funding(
                &admitted.bind(Some("tenant-A"), "operation:test"),
                &original,
                &caller
            ),
            Err(error) if error.code() == FindingDenialCode::Unavailable));
        assert!(matches!(verifier.mark_capture_pending(
                &admitted.bind(Some("tenant-A"), "operation:test"),
                &original,
                2
            ),
            Err(error) if error.code() == FindingDenialCode::Unavailable));
        Ok(())
    }
}
