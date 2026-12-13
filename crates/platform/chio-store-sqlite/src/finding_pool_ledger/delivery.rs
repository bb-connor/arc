// tenant-read-contract: finding_pool_debits; class=administrative; principal=kernel-admission
// Contracts: docs/security/trust-boundary-inventory.json
//! Delivery settlement history. A read and a subsequent write are independent
//! observations, so both validate the same purchase and signed transitions.

use chio_core::receipt::{
    body::ChioReceipt,
    decision::Decision,
    lineage::SignedBodyRef,
    metadata::{
        financial_settlement_projection, FinancialSettlementProjection, FindingDelivery,
        FINANCIAL_METADATA_KEY, FINDING_DELIVERY_METADATA_KEY,
    },
};
use chio_kernel::admission_operation::{
    AdmissionDispatchState, AdmissionOperationState, AdmissionReceiptMetadataV1,
    ADMISSION_RECEIPT_METADATA_KEY,
};
use rusqlite::{params, Connection, OptionalExtension};

use super::{
    chio_receipt_id, outbox, parse_body_ref, parse_state, parse_units, remaining_units,
    require_terminal_claim_binding, verify_rollback_anchor, AuthorizedFindingPoolTerminal,
    FindingPoolDebitReceipt, FindingPoolDebitState, FindingPoolLedgerError, FindingPoolMutation,
    FindingPoolMutationKind, FindingPoolTerminalBinding, FindingPoolTerminalDecision,
    FindingPoolTerminalState, SqliteFindingPoolLedger,
};

/// The admission store authenticates and retains the original admission
/// receipt. This ledger checks the link to it and separately authenticates its
/// own FindingPool receipts, which have different bodies and authority.
pub(super) fn lookup(
    ledger: &SqliteFindingPoolLedger,
    expected: &FindingPoolTerminalBinding<'_>,
) -> Result<FindingPoolTerminalState, FindingPoolLedgerError> {
    let binding = Binding::from(expected);
    binding.require_admission(expected.receipt)?;

    // A deferred, read-only snapshot covers both the debit and its signed
    // history. An anchored writer would advance the store generation on commit.
    let mut connection = ledger.connection()?;
    let snapshot = connection.transaction().map_err(storage)?;
    verify_rollback_anchor(&snapshot, &ledger.rollback_anchor)?;
    let stored = load(ledger, &snapshot, &binding)?;
    Ok(if stored.receipt.state == FindingPoolDebitState::Reserved {
        FindingPoolTerminalState::Pending
    } else {
        FindingPoolTerminalState::Exact
    })
}

pub(super) struct Binding<'a> {
    operation: &'a str,
    purchase: &'a str,
    allocation_body_ref: SignedBodyRef,
    tenant: Option<&'a str>,
    finding: &'a str,
    listing: &'a str,
    reservation: &'a str,
    payment: &'a str,
    accepted_bid: &'a str,
    venue_admission: &'a str,
    amount: u64,
    currency: &'a str,
    decision: FindingPoolTerminalDecision,
}

impl<'a> From<&'a AuthorizedFindingPoolTerminal> for Binding<'a> {
    fn from(value: &'a AuthorizedFindingPoolTerminal) -> Self {
        Self {
            operation: value.durable_admission_operation_id(),
            purchase: value.purchase_id(),
            allocation_body_ref: value.allocation_body_ref(),
            tenant: value.tenant_id(),
            finding: value.finding_id(),
            listing: value.listing_id(),
            reservation: value.reservation_id(),
            payment: value.authoritative_payment_operation_id(),
            accepted_bid: value.accepted_bid_envelope_sha256(),
            venue_admission: value.venue_admission_envelope_sha256(),
            amount: value.amount_units(),
            currency: value.currency(),
            decision: value.decision(),
        }
    }
}

impl<'a> From<&FindingPoolTerminalBinding<'a>> for Binding<'a> {
    fn from(value: &FindingPoolTerminalBinding<'a>) -> Self {
        Self {
            operation: value.durable_admission_operation_id,
            purchase: value.purchase_id,
            allocation_body_ref: value.allocation_body_ref,
            tenant: value.tenant_id,
            finding: value.finding_id,
            listing: value.listing_id,
            reservation: value.reservation_id,
            payment: value.authoritative_payment_operation_id,
            accepted_bid: value.accepted_bid_envelope_sha256,
            venue_admission: value.venue_admission_envelope_sha256,
            amount: value.amount_units,
            currency: value.currency,
            decision: value.decision,
        }
    }
}

impl Binding<'_> {
    fn require_admission(&self, receipt: &ChioReceipt) -> Result<(), FindingPoolLedgerError> {
        let conflict = || FindingPoolLedgerError::TerminalConflict;
        let body = receipt.body();
        body.validate_signable_semantics().map_err(|_| conflict())?;
        if receipt.id != chio_receipt_id(&body).map_err(|_| conflict())?
            || receipt.tenant_id.as_deref() != self.tenant
            || !matches!(receipt.action.verify_hash(), Ok(true))
        {
            return Err(conflict());
        }
        let metadata = receipt.metadata.as_ref().ok_or_else(conflict)?;
        let block = |key: &str| {
            metadata
                .get(key)
                .filter(|v| v.is_object())
                .ok_or_else(conflict)
        };
        let admission: AdmissionReceiptMetadataV1 =
            serde_json::from_value(block(ADMISSION_RECEIPT_METADATA_KEY)?.clone())
                .map_err(|_| conflict())?;
        if admission.operation_id.as_str() != self.operation
            || admission.projected_dispatch_state != AdmissionDispatchState::Terminal
            || admission.trusted_time_unix_ms / 1_000 != receipt.timestamp
        {
            return Err(conflict());
        }
        match (admission.projected_state, receipt.decision.as_ref()) {
            (
                AdmissionOperationState::Completed,
                Some(Decision::Allow | Decision::Incomplete { .. }),
            ) => {}
            (AdmissionOperationState::DeniedAfterDelivery, Some(Decision::Deny { .. }))
                if self.decision == FindingPoolTerminalDecision::Release => {}
            _ => return Err(conflict()),
        }
        let delivery: FindingDelivery =
            serde_json::from_value(block(FINDING_DELIVERY_METADATA_KEY)?.clone())
                .map_err(|_| conflict())?;
        delivery.validate().map_err(|_| conflict())?;
        if delivery.purchase_intent_id != self.purchase
            || delivery.finding_id != self.finding
            || delivery.listing_id != self.listing
            || delivery.reservation_id != self.reservation
            || delivery.authoritative_payment_operation_id != self.payment
            || delivery.accepted_bid_envelope_sha256 != self.accepted_bid
            || delivery.venue_admission_envelope_sha256 != self.venue_admission
        {
            return Err(conflict());
        }
        // Compare the amount that was actually charged. The debit records
        // the reserved price even when delivery released the entire hold.
        block(FINANCIAL_METADATA_KEY)?;
        let expected_cost = match self.decision {
            FindingPoolTerminalDecision::Finalize => self.amount,
            FindingPoolTerminalDecision::Release => 0,
        };
        match financial_settlement_projection(Some(metadata)).map_err(|_| conflict())? {
            Some(FinancialSettlementProjection::Charged {
                cost_charged,
                currency,
                ..
            }) if cost_charged == expected_cost && currency == self.currency => Ok(()),
            _ => Err(conflict()),
        }
    }
}

pub(super) struct StoredDelivery {
    pub(super) receipt: FindingPoolDebitReceipt,
    pub(super) target: FindingPoolDebitState,
    pub(super) signed: u64,
    claim_deadline: u64,
    allocation_expires: u64,
    pub(super) current_reserved: u64,
    pub(super) current_spent: u64,
}

fn storage(error: rusqlite::Error) -> FindingPoolLedgerError {
    FindingPoolLedgerError::Storage(error.to_string())
}

fn matched_debit(
    connection: &Connection,
    binding: &Binding<'_>,
) -> Result<(StoredDelivery, u64), FindingPoolLedgerError> {
    let row = connection
        .query_row(
            "SELECT d.allocation_body_ref, a.allocation_id, d.state, \
                    d.reserved_after_units, d.spent_after_units, a.signed_amount_units, \
                    a.reserved_units, a.spent_units, d.claimed_at_unix_ms, \
                    d.durable_admission_operation_id, \
                    d.tenant_id IS ?2 AND d.finding_id = ?3 AND d.listing_id = ?4 \
                    AND d.reservation_id = ?5 AND d.authoritative_payment_operation_id = ?6 \
                    AND d.accepted_bid_envelope_sha256 = ?7 AND d.venue_admission_envelope_sha256 = ?8 \
                    AND d.amount_units = ?9 AND d.currency = ?10 AND a.currency = ?10, d.claim_deadline_unix_ms, a.expires_at_unix_ms \
             FROM finding_pool_debits d \
             JOIN finding_pool_allocations a ON a.allocation_body_ref = d.allocation_body_ref \
             WHERE d.purchase_id = ?1",
            params![
                binding.purchase, binding.tenant, binding.finding, binding.listing,
                binding.reservation, binding.payment, binding.accepted_bid,
                binding.venue_admission, binding.amount.to_string(), binding.currency,
            ],
            |row| Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, bool>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, String>(12)?,
            )),
        )
        .optional()
        .map_err(storage)?
        .ok_or(FindingPoolLedgerError::ReservationMissing)?;
    let state = parse_state(&row.2)?;
    let target = match binding.decision {
        FindingPoolTerminalDecision::Finalize => FindingPoolDebitState::Finalized,
        FindingPoolTerminalDecision::Release => FindingPoolDebitState::Released,
    };
    let allocation_body_ref = parse_body_ref(&row.0)?;
    if !row.10
        || allocation_body_ref != binding.allocation_body_ref
        || (state != FindingPoolDebitState::Reserved && state != target)
    {
        return Err(FindingPoolLedgerError::TerminalConflict);
    }
    let claimed_at =
        require_terminal_claim_binding(row.8.as_deref(), row.9.as_deref(), binding.operation)?;
    let reserved = parse_units(&row.3, "debit.reserved_after_units")?;
    let spent = parse_units(&row.4, "debit.spent_after_units")?;
    let signed = parse_units(&row.5, "signed_amount_units")?;
    let delivery = StoredDelivery {
        receipt: FindingPoolDebitReceipt {
            purchase_id: binding.purchase.to_owned(),
            allocation_id: row.1,
            allocation_body_ref,
            amount_units: binding.amount,
            currency: binding.currency.to_owned(),
            state,
            reserved_after_units: reserved,
            spent_after_units: spent,
            remaining_after_units: remaining_units(signed, reserved, spent)?,
            replayed: true,
        },
        target,
        signed,
        claim_deadline: parse_units(&row.11, "claim_deadline_unix_ms")?,
        allocation_expires: parse_units(&row.12, "expires_at_unix_ms")?,
        current_reserved: parse_units(&row.6, "reserved_units")?,
        current_spent: parse_units(&row.7, "spent_units")?,
    };
    Ok((delivery, claimed_at))
}

pub(super) fn load(
    ledger: &SqliteFindingPoolLedger,
    connection: &Connection,
    binding: &Binding<'_>,
) -> Result<StoredDelivery, FindingPoolLedgerError> {
    let (delivery, claimed_at) = matched_debit(connection, binding)?;
    let history = verified_history(ledger, connection, binding.purchase)?;
    delivery.require_history(binding, claimed_at, &history)?;
    Ok(delivery)
}

/// Read under the same snapshot as the debit, including acknowledged receipts.
fn verified_history(
    ledger: &SqliteFindingPoolLedger,
    connection: &Connection,
    purchase: &str,
) -> Result<Vec<FindingPoolMutation>, FindingPoolLedgerError> {
    let pin = ledger.mutation_receipt_pin(connection)?;
    // A purchase has exactly one reserve, one claim, and at most one
    // terminal. A fourth row proves the history is ambiguous. Include already
    // acknowledged entries without acquiring, renewing or consuming leases.
    let mut statement = connection
        .prepare(
            "SELECT retained.receipt_id, retained.signed_receipt_json, \
                retained.purchase_id, retained.allocation_envelope_sha256, \
                retained.mutation_kind, retained.occurred_at_unix_ms, \
                debit.allocation_envelope_sha256, debit.tenant_id \
         FROM finding_pool_receipt_outbox AS retained \
         LEFT JOIN finding_pool_debits debit ON debit.purchase_id = retained.purchase_id \
         WHERE retained.purchase_id = ?1 ORDER BY retained.delivery_sequence LIMIT 4",
        )
        .map_err(storage)?;
    let mut rows = statement.query([purchase]).map_err(storage)?;
    let mut history = Vec::with_capacity(3);
    while let Some(row) = rows.next().map_err(storage)? {
        if history.len() == 3 {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        let (_, mutation) = outbox::verified_mutation(row, pin)?;
        history.push(mutation);
    }
    Ok(history)
}

/// Verify the one purchase and its signed mutations under the same transaction.
/// The caller checks independent request bindings before accepting this receipt.
pub(super) fn verified_debit(
    ledger: &SqliteFindingPoolLedger,
    connection: &Connection,
    purchase: &str,
) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
    let row = connection
        .query_row(
            "SELECT d.allocation_body_ref, a.allocation_id, d.tenant_id, d.amount_units, \
                d.currency, d.state, d.reserved_after_units, d.spent_after_units, \
                a.signed_amount_units, d.claim_deadline_unix_ms, d.claimed_at_unix_ms, \
                d.durable_admission_operation_id, a.expires_at_unix_ms \
         FROM finding_pool_debits d JOIN finding_pool_allocations a \
           ON d.allocation_body_ref = a.allocation_body_ref AND d.currency = a.currency \
         WHERE d.purchase_id = ?1",
            [purchase],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, Option<String>>(11)?,
                    row.get::<_, String>(12)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(FindingPoolLedgerError::ReservationMissing)?;
    let reserved = parse_units(&row.6, "debit.reserved_after_units")?;
    let spent = parse_units(&row.7, "debit.spent_after_units")?;
    let signed = parse_units(&row.8, "signed_amount_units")?;
    let receipt = FindingPoolDebitReceipt {
        purchase_id: purchase.to_owned(),
        allocation_id: row.1,
        allocation_body_ref: parse_body_ref(&row.0)?,
        amount_units: parse_units(&row.3, "debit.amount_units")?,
        currency: row.4,
        state: parse_state(&row.5)?,
        reserved_after_units: reserved,
        spent_after_units: spent,
        remaining_after_units: remaining_units(signed, reserved, spent)?,
        replayed: true,
    };
    let claim = match (row.10.as_deref(), row.11.as_deref()) {
        (None, None) => None,
        (Some(time), Some(id)) if !id.is_empty() => {
            Some((parse_units(time, "debit.claimed_at_unix_ms")?, id))
        }
        _ => return Err(FindingPoolLedgerError::TerminalConflict),
    };
    let history = verified_history(ledger, connection, purchase)?;
    DebitHistory {
        receipt: &receipt,
        signed,
        tenant: row.2.as_deref(),
        deadline: parse_units(&row.9, "claim_deadline_unix_ms")?,
        claim,
        expires: parse_units(&row.12, "expires_at_unix_ms")?,
    }
    .require(&history)?;
    Ok(receipt)
}

impl StoredDelivery {
    fn require_history(
        &self,
        binding: &Binding<'_>,
        claimed_at: u64,
        history: &[FindingPoolMutation],
    ) -> Result<(), FindingPoolLedgerError> {
        DebitHistory {
            receipt: &self.receipt,
            signed: self.signed,
            tenant: binding.tenant,
            deadline: self.claim_deadline,
            expires: self.allocation_expires,
            claim: Some((claimed_at, binding.operation)),
        }
        .require(history)
    }
}

struct DebitHistory<'a> {
    receipt: &'a FindingPoolDebitReceipt,
    signed: u64,
    tenant: Option<&'a str>,
    deadline: u64,
    expires: u64,
    claim: Option<(u64, &'a str)>,
}

impl DebitHistory<'_> {
    fn require(&self, history: &[FindingPoolMutation]) -> Result<(), FindingPoolLedgerError> {
        use FindingPoolDebitState::{Finalized, Released, Reserved};
        use FindingPoolMutationKind::{Claim, ExpiredRelease, Finalize, Release, Reserve};
        let conflict = FindingPoolLedgerError::TerminalConflict;
        let (reserve, claim, terminal) = match (self.receipt.state, self.claim, history) {
            (Reserved, None, [reserve]) => (reserve, None, None),
            (Released, None, [reserve, expiry]) if expiry.kind == ExpiredRelease => {
                (reserve, None, Some(expiry))
            }
            (Reserved, Some(_), [reserve, claim]) => (reserve, Some(claim), None),
            (Finalized, Some(_), [reserve, claim, end]) if end.kind == Finalize => {
                (reserve, Some(claim), Some(end))
            }
            (Released, Some(_), [reserve, claim, end]) if end.kind == Release => {
                (reserve, Some(claim), Some(end))
            }
            _ => return Err(conflict),
        };
        let reserved_at = parse_units(&reserve.occurred_at_unix_ms, "reserve.occurred_at_unix_ms")?;
        let deadline = reserved_at
            .checked_add(chio_kernel::finding_pool::FINDING_POOL_CLAIM_WINDOW_MS)
            .ok_or(FindingPoolLedgerError::TerminalConflict)?
            .min(self.expires);
        if reserve.kind != Reserve
            || reserve.state != Reserved
            || reserve.durable_admission_operation_id.is_some()
            || self.receipt.amount_units == 0
            || self.receipt.amount_units > self.signed
            || reserved_at >= self.deadline
            || self.deadline != deadline
        {
            return Err(conflict);
        }
        if let (Some(event), Some((at, operation))) = (claim, self.claim) {
            if event.kind != Claim
                || event.state != Reserved
                || at >= self.deadline
                || event.occurred_at_unix_ms != at.to_string()
                || event.durable_admission_operation_id.as_deref() != Some(operation)
            {
                return Err(conflict);
            }
        }
        if let Some(event) = terminal {
            if event.state != self.receipt.state
                || event.durable_admission_operation_id.as_deref() != self.claim.map(|(_, id)| id)
                || (event.kind == ExpiredRelease
                    && parse_units(&event.occurred_at_unix_ms, "expiry.occurred_at_unix_ms")?
                        < self.deadline)
            {
                return Err(conflict);
            }
        }
        let mut previous = 0;
        for event in history {
            let at = parse_units(&event.occurred_at_unix_ms, "mutation.occurred_at_unix_ms")?;
            let reserved =
                parse_units(&event.reserved_after_units, "mutation.reserved_after_units")?;
            let spent = parse_units(&event.spent_after_units, "mutation.spent_after_units")?;
            if at == 0
                || at < previous
                || event.purchase_id != self.receipt.purchase_id
                || event.tenant_id.as_deref() != self.tenant
                || event.allocation_envelope_sha256 != reserve.allocation_envelope_sha256
                || (event.state == Reserved && reserved < self.receipt.amount_units)
                || (event.state == Finalized && spent < self.receipt.amount_units)
                || event.allocation_id != self.receipt.allocation_id
                || event.amount_units != self.receipt.amount_units.to_string()
                || event.currency != self.receipt.currency
                || event.remaining_after_units
                    != remaining_units(self.signed, reserved, spent)?.to_string()
            {
                return Err(FindingPoolLedgerError::TerminalConflict);
            }
            previous = at;
        }
        // Claim does not rewrite the debit's immutable counters. Other
        // purchases may change totals between reserve, claim and settlement.
        let recorded = terminal.unwrap_or(reserve);
        if recorded.reserved_after_units != self.receipt.reserved_after_units.to_string()
            || recorded.spent_after_units != self.receipt.spent_after_units.to_string()
            || recorded.remaining_after_units != self.receipt.remaining_after_units.to_string()
        {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding_pool_ledger::initialize_schema;
    use chio_kernel::finding_pool::FINDING_POOL_MUTATION_SCHEMA_V1;
    use chio_test_support::prelude::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn binding() -> Binding<'static> {
        Binding {
            operation: "op-1",
            purchase: "purchase-1",
            allocation_body_ref: SignedBodyRef::from_hex(&"d".repeat(64))
                .test_expect("fixture allocation reference"),
            tenant: Some("tenant-1"),
            finding: "finding-1",
            listing: "listing-1",
            reservation: "reservation-1",
            payment: "payment-1",
            accepted_bid: "bid-1",
            venue_admission: "admission-1",
            amount: 10,
            currency: "USD",
            decision: FindingPoolTerminalDecision::Finalize,
        }
    }

    fn claimed_debit(
        state: &str,
        reserved: &str,
        spent: &str,
    ) -> Result<Connection, Box<dyn std::error::Error>> {
        let mut connection = Connection::open_in_memory()?;
        initialize_schema(&mut connection)?;
        let reference = "d".repeat(64);
        // The allocation has also seen unrelated purchases.
        connection.execute(
            "INSERT INTO finding_pool_allocations (\
                allocation_body_ref, allocation_id, pool_id, pool_sha256, purchaser_id, \
                purchaser_key_id, currency, signed_amount_units, reserved_units, spent_units, expires_at_unix_ms\
             ) VALUES (?1, 'allocation-1', 'pool-1', ?2, 'buyer-1', ?3, 'USD', '100', '35', '40', '90000')",
            params![reference, "a".repeat(64), "b".repeat(64)],
        )?;
        connection.execute(
            "INSERT INTO finding_pool_debits (\
                purchase_id, tenant_id, allocation_body_ref, allocation_envelope_sha256, \
                debit_request_binding_sha256, finding_id, listing_id, reservation_id, \
                authoritative_payment_operation_id, accepted_bid_envelope_sha256, \
                venue_admission_envelope_sha256, amount_units, currency, state, \
                claim_deadline_unix_ms, claimed_at_unix_ms, durable_admission_operation_id, \
                reserved_after_units, spent_after_units\
             ) VALUES ('purchase-1','tenant-1',?1,?2,?3,'finding-1','listing-1','reservation-1',\
                       'payment-1','bid-1','admission-1','10','USD',?4,'31000','2000','op-1',?5,?6)",
            params![
                reference,
                "e".repeat(64),
                "f".repeat(64),
                state,
                reserved,
                spent
            ],
        )?;
        connection.execute_batch("PRAGMA query_only=ON")?;
        Ok(connection)
    }

    #[test]
    fn delivery_read_matches_every_claim_field_without_changing_the_ledger() -> TestResult {
        let db = claimed_debit("reserved", "10", "0")?;
        let changes = db.total_changes();
        let (stored, at) = matched_debit(&db, &binding())?;
        assert_eq!(at, 2_000);
        assert_eq!(stored.receipt.state, FindingPoolDebitState::Reserved);
        assert_eq!(stored.receipt.remaining_after_units, 90);
        assert!(matches!(
            matched_debit(
                &db,
                &Binding {
                    purchase: "unknown",
                    ..binding()
                }
            ),
            Err(FindingPoolLedgerError::ReservationMissing)
        ));
        for mismatch in [
            Binding {
                allocation_body_ref: SignedBodyRef::from_hex(&"a".repeat(64))?,
                ..binding()
            },
            Binding {
                operation: "other",
                ..binding()
            },
            Binding {
                tenant: None,
                ..binding()
            },
            Binding {
                tenant: Some("other"),
                ..binding()
            },
            Binding {
                finding: "other",
                ..binding()
            },
            Binding {
                listing: "other",
                ..binding()
            },
            Binding {
                reservation: "other",
                ..binding()
            },
            Binding {
                payment: "other",
                ..binding()
            },
            Binding {
                accepted_bid: "other",
                ..binding()
            },
            Binding {
                venue_admission: "other",
                ..binding()
            },
            Binding {
                amount: 11,
                ..binding()
            },
            Binding {
                currency: "EUR",
                ..binding()
            },
        ] {
            assert!(matches!(
                matched_debit(&db, &mismatch),
                Err(FindingPoolLedgerError::TerminalConflict)
            ));
        }
        assert_eq!(db.total_changes(), changes);
        Ok(())
    }

    // These are transition data for the comparison helper only. The ledger
    // always verifies each signed receipt under CR-6 before that comparison.
    fn reserve() -> FindingPoolMutation {
        FindingPoolMutation {
            schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_owned(),
            kind: FindingPoolMutationKind::Reserve,
            purchase_id: "purchase-1".into(),
            tenant_id: Some("tenant-1".into()),
            allocation_id: "allocation-1".into(),
            allocation_envelope_sha256: "e".repeat(64),
            amount_units: "10".into(),
            currency: "USD".into(),
            state: FindingPoolDebitState::Reserved,
            reserved_after_units: "10".into(),
            spent_after_units: "0".into(),
            remaining_after_units: "90".into(),
            occurred_at_unix_ms: "1000".into(),
            durable_admission_operation_id: None,
        }
    }

    fn claim() -> FindingPoolMutation {
        FindingPoolMutation {
            kind: FindingPoolMutationKind::Claim,
            durable_admission_operation_id: Some("op-1".into()),
            occurred_at_unix_ms: "2000".into(),
            reserved_after_units: "15".into(),
            remaining_after_units: "85".into(),
            ..reserve()
        }
    }

    #[test]
    fn debit_history_binds_deadline_to_reserve_time_and_allocation_expiry() -> TestResult {
        let db = claimed_debit("reserved", "10", "0")?;
        let (stored, _) = matched_debit(&db, &binding())?;
        let mut debit = DebitHistory {
            receipt: &stored.receipt,
            signed: 100,
            tenant: Some("tenant-1"),
            deadline: 31_000,
            expires: 90_000,
            claim: None,
        };
        debit.require(&[reserve()])?;
        for invalid in [
            vec![],
            vec![claim()],
            vec![reserve(), claim()],
            vec![reserve(), reserve()],
        ] {
            assert_eq!(
                debit.require(&invalid),
                Err(FindingPoolLedgerError::TerminalConflict)
            );
        }
        for deadline in [0, 1_000, 30_999, 31_001, u64::MAX] {
            debit.deadline = deadline;
            assert_eq!(
                debit.require(&[reserve()]),
                Err(FindingPoolLedgerError::TerminalConflict)
            );
        }
        debit.expires = 4_000;
        debit.deadline = 4_000;
        debit.require(&[reserve()])?;
        debit.deadline = 31_000;
        assert_eq!(
            debit.require(&[reserve()]),
            Err(FindingPoolLedgerError::TerminalConflict)
        );
        let overflow = FindingPoolMutation {
            occurred_at_unix_ms: (u64::MAX - 5).to_string(),
            ..reserve()
        };
        assert_eq!(
            debit.require(&[overflow]),
            Err(FindingPoolLedgerError::TerminalConflict)
        );
        Ok(())
    }

    #[test]
    fn expired_debit_requires_signed_expiry_in_order_and_no_claim() -> TestResult {
        let db = claimed_debit("released", "0", "0")?;
        let expected = Binding {
            decision: FindingPoolTerminalDecision::Release,
            ..binding()
        };
        let (stored, _) = matched_debit(&db, &expected)?;
        let debit = DebitHistory {
            receipt: &stored.receipt,
            signed: 100,
            tenant: Some("tenant-1"),
            deadline: 31_000,
            expires: 90_000,
            claim: None,
        };
        let end = FindingPoolMutation {
            kind: FindingPoolMutationKind::ExpiredRelease,
            state: FindingPoolDebitState::Released,
            reserved_after_units: "0".into(),
            remaining_after_units: "100".into(),
            occurred_at_unix_ms: "31000".into(),
            ..reserve()
        };
        debit.require(&[reserve(), end.clone()])?;
        for invalid in [
            FindingPoolMutation {
                occurred_at_unix_ms: "30999".into(),
                ..end.clone()
            },
            FindingPoolMutation {
                kind: FindingPoolMutationKind::Release,
                ..end.clone()
            },
            FindingPoolMutation {
                durable_admission_operation_id: Some("op-1".into()),
                ..end.clone()
            },
            FindingPoolMutation {
                allocation_envelope_sha256: "a".repeat(64),
                ..end.clone()
            },
            FindingPoolMutation {
                currency: "EUR".into(),
                ..end.clone()
            },
            FindingPoolMutation {
                remaining_after_units: "90".into(),
                ..end.clone()
            },
        ] {
            assert_eq!(
                debit.require(&[reserve(), invalid]),
                Err(FindingPoolLedgerError::TerminalConflict)
            );
        }
        assert_eq!(
            debit.require(&[reserve(), claim(), end]),
            Err(FindingPoolLedgerError::TerminalConflict)
        );
        Ok(())
    }

    #[test]
    fn pending_delivery_requires_the_exact_ordered_claim_and_no_terminal() -> TestResult {
        let db = claimed_debit("reserved", "10", "0")?;
        let (stored, at) = matched_debit(&db, &binding())?;
        stored.require_history(&binding(), at, &[reserve(), claim()])?;
        for invalid in [
            vec![],
            vec![reserve()],
            vec![claim(), reserve()],
            vec![reserve(), claim(), claim()],
            vec![
                reserve(),
                FindingPoolMutation {
                    occurred_at_unix_ms: "2001".into(),
                    ..claim()
                },
            ],
            vec![
                reserve(),
                FindingPoolMutation {
                    durable_admission_operation_id: Some("other".into()),
                    ..claim()
                },
            ],
            vec![
                reserve(),
                FindingPoolMutation {
                    tenant_id: None,
                    ..claim()
                },
            ],
        ] {
            assert_eq!(
                stored.require_history(&binding(), at, &invalid),
                Err(FindingPoolLedgerError::TerminalConflict)
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_history_requires_the_matching_decision_and_immutable_counters() -> TestResult {
        use FindingPoolTerminalDecision::{Finalize, Release};
        for (decision, opposite, state, kind, spent) in [
            (
                Finalize,
                Release,
                "finalized",
                FindingPoolMutationKind::Finalize,
                "10",
            ),
            (
                Release,
                Finalize,
                "released",
                FindingPoolMutationKind::Release,
                "0",
            ),
        ] {
            let db = claimed_debit(state, "5", spent)?;
            let expected = Binding {
                decision,
                ..binding()
            };
            let (stored, at) = matched_debit(&db, &expected)?;
            let terminal = FindingPoolMutation {
                kind,
                state: stored.target,
                occurred_at_unix_ms: "3000".into(),
                reserved_after_units: "5".into(),
                spent_after_units: spent.into(),
                remaining_after_units: stored.receipt.remaining_after_units.to_string(),
                ..claim()
            };
            stored.require_history(&expected, at, &[reserve(), claim(), terminal.clone()])?;
            assert!(matches!(
                matched_debit(
                    &db,
                    &Binding {
                        decision: opposite,
                        ..binding()
                    }
                ),
                Err(FindingPoolLedgerError::TerminalConflict)
            ));
            assert!(stored
                .require_history(&expected, at, &[reserve(), claim()])
                .is_err());
            let later = FindingPoolMutation {
                reserved_after_units: "35".into(),
                spent_after_units: "40".into(),
                remaining_after_units: "25".into(),
                ..terminal
            };
            assert_eq!(
                stored.require_history(&expected, at, &[reserve(), claim(), later]),
                Err(FindingPoolLedgerError::TerminalConflict)
            );
        }
        Ok(())
    }
}
