// tenant-read-contract: finding_pool_debits; class=administrative; principal=kernel-admission
// Contracts: docs/security/trust-boundary-inventory.json
//! Qualifying SQLite ledger for authenticated cognition-market pool debits.
//!
//! Each mutation runs in a SQLite `BEGIN IMMEDIATE` transaction. The signed
//! pool amount, pending reservations, and finalized spend are stored as
//! canonical decimal text so the complete Rust `u64` domain is preserved. A
//! unique `pool_id` binding enforces one purchaser allocation per pool, and
//! exact purchase-id and delivery-terminal replay are durable.
//!
//! A signed body reference names the allocation across hedged signatures.
//! The envelope digest records the original bytes of each purchase for its
//! signed mutation evidence. It never selects a balance or authorizes a debit.

use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chio_core::crypto::{ensure_schema_role, verify_wrapped, AuthorityRole, Keypair, PublicKey};
use chio_core::receipt::body::{chio_receipt_id, ChioReceipt};
use chio_core::receipt::lineage::SignedBodyRef;
use chio_core::receipt::signing::ChioReceiptSigningBody;
use chio_kernel::finding_pool::{
    AuthorizedFindingPoolClaim, AuthorizedFindingPoolDebit, AuthorizedFindingPoolDebitReplay,
    AuthorizedFindingPoolRecoveryRelease, AuthorizedFindingPoolTerminal,
    AuthorizedFindingPoolUnknownDispatchTerminal, FindingPoolDebitAuthorityResolver,
    FindingPoolDebitReceipt, FindingPoolDebitState, FindingPoolLedger, FindingPoolLedgerError,
    FindingPoolMutation, FindingPoolMutationAttestor, FindingPoolMutationKind,
    FindingPoolTerminalBinding, FindingPoolTerminalDecision, FindingPoolTerminalState,
    QualifiedFindingPoolLedger, FINDING_POOL_MUTATION_SCHEMA_V1,
};
use chio_security_types::clock::ClockError;
use r2d2::{Pool, PooledConnection};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};

use crate::{is_in_memory_sqlite_path, sqlite_parent_dir_to_create};

mod delivery;
mod expiration;
mod outbox;
mod qualification;
mod schema;

use chio_rollback_anchor::RollbackGenerationAnchor;
use expiration::expired_unclaimed_reservations;
use outbox::{
    acknowledge_mutation_receipt, advance_outbox_lease_epoch, claim_pending_mutation_receipts,
    has_pending_mutation_receipts, OutboxLeaseClock,
};
use qualification::{
    acquire_domain_lease, bind_ledger_store, bind_receipt_authority, bind_receipt_configuration,
    bind_rollback_anchor, open_rollback_anchor, prepare_database_identity,
    refuse_unauthored_receipt_outbox, verify_rollback_anchor, AnchoredLedgerTransaction,
    FindingPoolDomainLease, QualifiedDatabaseIdentity,
};
use schema::initialize_schema;

const MAX_EXPIRED_RECLAMATIONS_PER_DEBIT: usize = 64;
const MUTATION_RECEIPT_SCHEMA: &str = "chio.finding.pool-mutation-receipt.v1";

#[derive(Clone)]
pub struct SqliteFindingPoolLedger {
    pool: Pool<SqliteConnectionManager>,
    ledger_domain: String,
    ledger_store_binding_sha256: String,
    database_identity: QualifiedDatabaseIdentity,
    rollback_anchor: Arc<RollbackGenerationAnchor>,
    outbox_lease_clock: Arc<OutboxLeaseClock>,
    debit_authorities: Arc<dyn FindingPoolDebitAuthorityResolver>,
    receipt_authority: Arc<OnceLock<PublicKey>>,
    _domain_lease: Arc<FindingPoolDomainLease>,
}

impl SqliteFindingPoolLedger {
    /// Open the qualifying durable backend.
    ///
    /// In-memory paths are refused because restart durability is part of the
    /// hard-ceiling qualification. `store_identity` must be held outside the
    /// SQLite database. `rollback_anchor_root` must be on a different
    /// filesystem device so the same storage snapshot cannot roll back both
    /// records. The host supplies its local keypair only while opening the
    /// ledger. Its public identity, database identity and anchor instance id
    /// bind the store. Neither the keypair nor a serialized copy is retained.
    /// The host resolver supplies independent allocation and purchaser pins
    /// for both fresh authorizations and historical replays.
    pub fn open_qualified(
        path: impl AsRef<Path>,
        ledger_domain: impl Into<String>,
        store_identity: &Keypair,
        rollback_anchor_root: impl AsRef<Path>,
        debit_authorities: Arc<dyn FindingPoolDebitAuthorityResolver>,
    ) -> Result<Self, FindingPoolLedgerError> {
        Self::open_qualified_with_clock(
            path,
            ledger_domain,
            store_identity,
            rollback_anchor_root,
            Arc::new(chio_security_types::clock::SystemClock),
            debit_authorities,
        )
    }

    pub fn open_qualified_with_clock(
        path: impl AsRef<Path>,
        ledger_domain: impl Into<String>,
        store_identity: &Keypair,
        rollback_anchor_root: impl AsRef<Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        debit_authorities: Arc<dyn FindingPoolDebitAuthorityResolver>,
    ) -> Result<Self, FindingPoolLedgerError> {
        let ledger_domain = ledger_domain.into();
        validate_ledger_domain(&ledger_domain)?;
        let path = path.as_ref();
        let path_text = path.to_str().ok_or_else(|| {
            FindingPoolLedgerError::Storage("SQLite path is not valid UTF-8".to_string())
        })?;
        let empty_uri_filename = sqlite_uri_filename_is_empty(path_text);
        if path_text.is_empty()
            || empty_uri_filename
            || is_in_memory_sqlite_path(path_text)
            || crate::sqlite_uri_disables_locking(path_text)
            || crate::sqlite_uri_is_read_only(path_text)
        {
            return Err(FindingPoolLedgerError::Storage(
                "qualified finding pool ledger requires a durable SQLite path".to_string(),
            ));
        }
        if let Some(parent) = qualified_sqlite_parent_dir(path, path_text)? {
            create_qualified_sqlite_parent(&parent)?;
        }
        let database_identity = prepare_database_identity(path_text)?;
        chio_rollback_anchor::require_separate_snapshot_domain(
            database_identity.path(),
            rollback_anchor_root.as_ref(),
        )
        .map_err(FindingPoolLedgerError::Storage)?;
        let manager =
            SqliteConnectionManager::file(database_identity.path()).with_init(|connection| {
                connection.busy_timeout(Duration::from_secs(30))?;
                connection.execute_batch("PRAGMA foreign_keys = ON;")?;
                Ok(())
            });
        // Qualify the catalog and enable WAL before opening additional handles.
        let pool = crate::pool::sqlite_pool_builder()
            .min_idle(Some(0))
            .max_size(8)
            .build(manager)
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        let domain_lease = acquire_domain_lease(&ledger_domain, database_identity.path())?;
        let rollback_anchor = open_rollback_anchor(
            rollback_anchor_root.as_ref(),
            &ledger_domain,
            &database_identity,
            store_identity,
        )?;
        let ledger_store_binding_sha256;
        let outbox_lease_epoch;
        {
            let mut connection = pool
                .get()
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            // Reject an incompatible catalog before changing the database's journal mode.
            initialize_schema(&mut connection)?;
            connection
                .execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            verify_qualified_connection(&connection)?;
            bind_ledger_domain(&connection, &ledger_domain)?;
            bind_rollback_anchor(&connection, &rollback_anchor)?;
            ledger_store_binding_sha256 = bind_ledger_store(
                &mut connection,
                &ledger_domain,
                &database_identity,
                store_identity,
                &rollback_anchor,
            )?;
            refuse_unauthored_receipt_outbox(&connection)?;
            outbox_lease_epoch = domain_lease
                .initialize_outbox_lease_epoch(|| advance_outbox_lease_epoch(&connection))?;
            connection
                .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
                .map_err(|error| {
                    FindingPoolLedgerError::Storage(format!(
                        "qualified finding pool ledger is not writable: {error}"
                    ))
                })?;
        }
        Ok(Self {
            pool,
            ledger_domain,
            ledger_store_binding_sha256,
            database_identity,
            rollback_anchor,
            outbox_lease_clock: Arc::new(OutboxLeaseClock::new(outbox_lease_epoch, clock)),
            debit_authorities,
            receipt_authority: Arc::new(OnceLock::new()),
            _domain_lease: domain_lease,
        })
    }

    fn connection(
        &self,
    ) -> Result<PooledConnection<SqliteConnectionManager>, FindingPoolLedgerError> {
        self.database_identity.validate()?;
        let connection = self
            .pool
            .get()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        self.database_identity.validate_connection(&connection)?;
        verify_qualified_connection(&connection)?;
        verify_rollback_anchor(&connection, &self.rollback_anchor)?;
        Ok(connection)
    }

    fn transaction<'connection>(
        &self,
        connection: &'connection mut rusqlite::Connection,
    ) -> Result<AnchoredLedgerTransaction<'connection>, FindingPoolLedgerError> {
        self.database_identity.validate_connection(connection)?;
        AnchoredLedgerTransaction::begin(connection, Arc::clone(&self.rollback_anchor))
    }

    fn install_receipt_authority(
        &self,
        authority: &PublicKey,
        receipt_sink_id: Option<&str>,
    ) -> Result<(), FindingPoolLedgerError> {
        if self
            .receipt_authority
            .get()
            .is_some_and(|pinned| pinned != authority)
        {
            return Err(FindingPoolLedgerError::ReceiptAuthorityMismatch);
        }
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        match receipt_sink_id {
            Some(sink) => bind_receipt_configuration(&transaction, authority, sink)?,
            None => bind_receipt_authority(&transaction, authority)?,
        }
        transaction.commit()?;
        // Publish the host pin only after the complete binding commits. All
        // clones of this handle share it. A new opening must be pinned again.
        if self.receipt_authority.get_or_init(|| authority.clone()) != authority {
            return Err(FindingPoolLedgerError::ReceiptAuthorityMismatch);
        }
        Ok(())
    }

    fn mutation_receipt_pin(
        &self,
        connection: &rusqlite::Connection,
    ) -> Result<&PublicKey, FindingPoolLedgerError> {
        let pinned = self
            .receipt_authority
            .get()
            .ok_or(FindingPoolLedgerError::ReceiptAuthorityMissing)?;
        let stored_id = connection
            .query_row(
                "SELECT receipt_authority_id FROM finding_pool_ledger_metadata WHERE singleton = 1",
                [],
                |row| row.get::<_, Option<String>>(0),
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
            .ok_or(FindingPoolLedgerError::ReceiptAuthorityMissing)?;
        if stored_id != pinned.id().to_hex() {
            return Err(FindingPoolLedgerError::ReceiptAuthorityMismatch);
        }
        // CR-6 must be registered for FindingPool before invoking an attestor
        // or consuming a retained receipt. Ordinary receipt authority is disjoint.
        ensure_schema_role(MUTATION_RECEIPT_SCHEMA, AuthorityRole::FindingPool)
            .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
        if !chio_core::registered_wrapper_schema(MUTATION_RECEIPT_SCHEMA) {
            return Err(FindingPoolLedgerError::Receipt(
                "finding pool mutation receipt schema is unavailable".to_owned(),
            ));
        }
        Ok(pinned)
    }

    /// Finalized spend across all signatures of one allocation statement.
    pub fn spent_units(
        &self,
        allocation_body_ref: &SignedBodyRef,
    ) -> Result<Option<u64>, FindingPoolLedgerError> {
        self.allocation_counter(allocation_body_ref, "spent_units")
    }

    /// Outstanding reservations against one signed allocation statement.
    pub fn reserved_units(
        &self,
        allocation_body_ref: &SignedBodyRef,
    ) -> Result<Option<u64>, FindingPoolLedgerError> {
        self.allocation_counter(allocation_body_ref, "reserved_units")
    }

    fn allocation_counter(
        &self,
        allocation_body_ref: &SignedBodyRef,
        column: &'static str,
    ) -> Result<Option<u64>, FindingPoolLedgerError> {
        let connection = self.connection()?;
        let sql = format!(
            "SELECT {column} FROM finding_pool_allocations \
             WHERE allocation_body_ref = ?1"
        );
        let value = connection
            .query_row(&sql, [allocation_body_ref.to_hex()], |row| {
                row.get::<_, String>(0)
            })
            .optional()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        value.map(|text| parse_units(&text, column)).transpose()
    }
}

fn qualified_sqlite_parent_dir(
    path: &Path,
    path_text: &str,
) -> Result<Option<std::path::PathBuf>, FindingPoolLedgerError> {
    if !path_text.starts_with("file:") {
        return Ok(sqlite_parent_dir_to_create(path));
    }
    let filesystem_path = crate::sqlite_filesystem_path(path_text);
    let encoded_filename = filesystem_path.to_str().ok_or_else(|| {
        FindingPoolLedgerError::Storage("SQLite URI filename is not valid UTF-8".to_string())
    })?;
    let decoded_filename = crate::percent_decode_sqlite_uri_component(encoded_filename)
        .ok_or_else(|| {
            FindingPoolLedgerError::Storage(
                "SQLite URI filename has invalid percent encoding".to_string(),
            )
        })?;
    if decoded_filename.contains('\0') {
        return Err(FindingPoolLedgerError::Storage(
            "SQLite URI filename contains a NUL byte".to_string(),
        ));
    }
    Ok(Path::new(&decoded_filename)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf))
}

fn create_qualified_sqlite_parent(parent: &Path) -> Result<(), FindingPoolLedgerError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(parent)
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
}

fn sqlite_uri_filename_is_empty(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("file:") else {
        return false;
    };
    let rest = rest.split_once('#').map_or(rest, |(uri, _)| uri);
    let name = rest.split_once('?').map_or(rest, |(name, _)| name);
    if let Some(authority_and_path) = name.strip_prefix("//") {
        return !authority_and_path.contains('/');
    }
    name.is_empty()
}

fn verify_qualified_connection(
    connection: &rusqlite::Connection,
) -> Result<(), FindingPoolLedgerError> {
    let journal_mode = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let foreign_keys = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let locking_mode = connection
        .query_row("PRAGMA locking_mode", [], |row| row.get::<_, String>(0))
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    if !journal_mode.eq_ignore_ascii_case("wal")
        || foreign_keys != 1
        || (!locking_mode.eq_ignore_ascii_case("normal")
            && !locking_mode.eq_ignore_ascii_case("exclusive"))
    {
        return Err(FindingPoolLedgerError::Storage(
            "qualified finding pool ledger did not activate WAL, foreign keys, and file locking"
                .to_string(),
        ));
    }
    Ok(())
}

/// A comparison key for a debit that lost a concurrent purchase race.
/// It contains no clock or physical envelope and cannot issue a reservation.
struct DebitMatch<'a> {
    purchase_id: &'a str,
    allocation_body_ref: SignedBodyRef,
    allocation_id: &'a str,
    purchaser_key_id: String,
    debit_request_binding_sha256: &'a str,
    tenant_id: Option<&'a str>,
    finding_id: &'a str,
    listing_id: &'a str,
    reservation_id: &'a str,
    authoritative_payment_operation_id: &'a str,
    accepted_bid_envelope_sha256: &'a str,
    venue_admission_envelope_sha256: &'a str,
    debit_amount_units: u64,
    currency: &'a str,
    signed_amount_units: u64,
}

impl<'a> From<&'a AuthorizedFindingPoolDebit> for DebitMatch<'a> {
    fn from(debit: &'a AuthorizedFindingPoolDebit) -> Self {
        Self {
            purchase_id: debit.purchase_id(),
            allocation_body_ref: debit.allocation_body_ref(),
            allocation_id: debit.allocation_id(),
            purchaser_key_id: debit.purchaser_key().id().to_hex(),
            debit_request_binding_sha256: debit.debit_request_binding_sha256(),
            tenant_id: debit.tenant_id(),
            finding_id: debit.finding_id(),
            listing_id: debit.listing_id(),
            reservation_id: debit.reservation_id(),
            authoritative_payment_operation_id: debit.authoritative_payment_operation_id(),
            accepted_bid_envelope_sha256: debit.accepted_bid_envelope_sha256(),
            venue_admission_envelope_sha256: debit.venue_admission_envelope_sha256(),
            debit_amount_units: debit.debit_amount_units(),
            currency: debit.currency(),
            signed_amount_units: debit.signed_amount_units(),
        }
    }
}

impl SqliteFindingPoolLedger {
    fn with_debit(
        &self,
        expected: &DebitMatch<'_>,
        request_window: impl FnOnce() -> (u64, u64),
        attestor: &FindingPoolMutationAttestor<'_>,
        reserve: impl FnOnce(
            &rusqlite::Transaction<'_>,
        ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let mut connection = self.connection()?;
        // One BEGIN IMMEDIATE spans the existing-purchase decision, expiry
        // reclamation and insertion. No competing writer can claim the id
        // between a negative lookup and the new reservation.
        let transaction = self.transaction(&mut connection)?;
        // A dangling purchase must refuse on its missing allocation columns,
        // never appear absent and trigger cleanup for another allocation.
        if let Some(existing) = transaction
            .query_row(
                "SELECT d.allocation_body_ref, a.allocation_id, \
                        d.debit_request_binding_sha256, d.tenant_id, d.finding_id, \
                        d.listing_id, d.reservation_id, \
                        d.authoritative_payment_operation_id, \
                        d.accepted_bid_envelope_sha256, \
                        d.venue_admission_envelope_sha256, d.amount_units, \
                        d.currency, d.state, d.reserved_after_units, \
                        d.spent_after_units, a.signed_amount_units, a.purchaser_key_id \
                 FROM finding_pool_debits d \
                 LEFT JOIN finding_pool_allocations a \
                   ON a.allocation_body_ref = d.allocation_body_ref \
                 WHERE d.purchase_id = ?1",
                [expected.purchase_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, String>(13)?,
                        row.get::<_, String>(14)?,
                        row.get::<_, String>(15)?,
                        row.get::<_, String>(16)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
        {
            let amount = parse_units(&existing.10, "debit.amount_units")?;
            let state = parse_state(&existing.12)?;
            let reserved_after = parse_units(&existing.13, "debit.reserved_after_units")?;
            let spent_after = parse_units(&existing.14, "debit.spent_after_units")?;
            let signed = parse_units(&existing.15, "signed_amount_units")?;
            if parse_body_ref(&existing.0)? != expected.allocation_body_ref
                || existing.1 != expected.allocation_id
                || existing.2 != expected.debit_request_binding_sha256
                || existing.16 != expected.purchaser_key_id
                || existing.3.as_deref() != expected.tenant_id
                || existing.4 != expected.finding_id
                || existing.5 != expected.listing_id
                || existing.6 != expected.reservation_id
                || existing.7 != expected.authoritative_payment_operation_id
                || existing.8 != expected.accepted_bid_envelope_sha256
                || existing.9 != expected.venue_admission_envelope_sha256
                || amount != expected.debit_amount_units
                || existing.11 != expected.currency
                || signed != expected.signed_amount_units
            {
                return Err(FindingPoolLedgerError::ReplayConflict);
            }
            let remaining = remaining_units(signed, reserved_after, spent_after)?;
            // No commit: even a no-op anchored commit advances the generation.
            return Ok(FindingPoolDebitReceipt {
                purchase_id: expected.purchase_id.to_string(),
                allocation_id: existing.1,
                allocation_body_ref: expected.allocation_body_ref,
                amount_units: amount,
                currency: expected.currency.to_string(),
                state,
                reserved_after_units: reserved_after,
                spent_after_units: spent_after,
                remaining_after_units: remaining,
                replayed: true,
            });
        }

        let (requested_at, expires_at) = request_window();
        let (trusted, advanced) = advance_time_floor(&transaction, requested_at)?;
        // The kernel verified all expiring authorizations at requested_at.
        // A later concurrent floor cannot extend any of those proofs.
        if trusted > requested_at {
            return Err(if trusted >= expires_at {
                FindingPoolLedgerError::AllocationNotLive
            } else {
                FindingPoolLedgerError::Clock(ClockError::WallClockRegression)
            });
        }
        let reclaimed = reclaim_expired_unclaimed(
            self,
            &transaction,
            &expected.allocation_body_ref,
            trusted,
            None,
            attestor,
        )?;
        finish_new_debit(transaction, advanced || reclaimed, reserve)
    }

    fn reserve_new_debit(
        &self,
        transaction: &rusqlite::Transaction<'_>,
        debit: &AuthorizedFindingPoolDebit,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let allocation_body_ref = debit.allocation_body_ref();
        let allocation_ref_hex = allocation_body_ref.to_hex();
        let purchaser_key_id = debit.purchaser_key().id().to_hex();
        if debit.debit_requested_at_unix_ms() < debit.allocation_issued_at_unix_ms()
            || debit.debit_requested_at_unix_ms() >= debit.allocation_expires_at_unix_ms()
        {
            return Err(FindingPoolLedgerError::AllocationNotLive);
        }

        transaction
            .execute(
                "INSERT OR IGNORE INTO finding_pool_allocations (\
                    allocation_body_ref, allocation_id, pool_id, pool_sha256, \
                    purchaser_id, purchaser_key_id, currency, signed_amount_units, \
                    reserved_units, spent_units, expires_at_unix_ms\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '0', '0', ?9)",
                params![
                    allocation_ref_hex,
                    debit.allocation_id(),
                    debit.pool_id(),
                    debit.pool_sha256(),
                    debit.purchaser_id(),
                    purchaser_key_id,
                    debit.currency(),
                    debit.signed_amount_units().to_string(),
                    debit.allocation_expires_at_unix_ms().to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;

        let allocation = transaction
            .query_row(
                "SELECT allocation_body_ref, allocation_id, pool_sha256, \
                        purchaser_id, purchaser_key_id, currency, signed_amount_units, \
                        reserved_units, spent_units, expires_at_unix_ms \
                 FROM finding_pool_allocations WHERE pool_id = ?1",
                [debit.pool_id()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                    ))
                },
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if parse_body_ref(&allocation.0)? != allocation_body_ref
            || allocation.1 != debit.allocation_id()
            || allocation.2 != debit.pool_sha256()
            || allocation.3 != debit.purchaser_id()
            || allocation.4 != purchaser_key_id
            || allocation.5 != debit.currency()
            || parse_units(&allocation.6, "signed_amount_units")? != debit.signed_amount_units()
            || parse_units(&allocation.9, "expires_at_unix_ms")?
                != debit.allocation_expires_at_unix_ms()
        {
            return Err(FindingPoolLedgerError::PoolBindingConflict);
        }
        let reserved = parse_units(&allocation.7, "reserved_units")?;
        let spent = parse_units(&allocation.8, "spent_units")?;
        let reserved_after = reserved
            .checked_add(debit.debit_amount_units())
            .ok_or(FindingPoolLedgerError::AmountExceeded)?;
        let encumbered = spent
            .checked_add(reserved_after)
            .ok_or(FindingPoolLedgerError::AmountExceeded)?;
        if encumbered > debit.signed_amount_units() {
            return Err(FindingPoolLedgerError::AmountExceeded);
        }
        let changed = transaction
            .execute(
                "UPDATE finding_pool_allocations SET reserved_units = ?2 \
                 WHERE allocation_body_ref = ?1 AND reserved_units = ?3",
                params![
                    allocation_ref_hex,
                    reserved_after.to_string(),
                    reserved.to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant("reservation compare-and-set failed"));
        }
        transaction
            .execute(
                "INSERT INTO finding_pool_debits (\
                    purchase_id, tenant_id, allocation_body_ref, allocation_envelope_sha256, \
                    debit_request_binding_sha256, finding_id, listing_id, \
                    reservation_id, authoritative_payment_operation_id, \
                    accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                    amount_units, currency, state, claim_deadline_unix_ms, \
                    claimed_at_unix_ms, reserved_after_units, spent_after_units\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                           'reserved', ?14, NULL, ?15, ?16)",
                params![
                    debit.purchase_id(),
                    debit.tenant_id(),
                    allocation_ref_hex,
                    debit.allocation_envelope_sha256(),
                    debit.debit_request_binding_sha256(),
                    debit.finding_id(),
                    debit.listing_id(),
                    debit.reservation_id(),
                    debit.authoritative_payment_operation_id(),
                    debit.accepted_bid_envelope_sha256(),
                    debit.venue_admission_envelope_sha256(),
                    debit.debit_amount_units().to_string(),
                    debit.currency(),
                    debit.claim_deadline_unix_ms().to_string(),
                    reserved_after.to_string(),
                    spent.to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        record_mutation_receipt(
            self,
            transaction,
            mutation_for_purchase(
                transaction,
                debit.purchase_id(),
                FindingPoolMutationKind::Reserve,
                debit.debit_requested_at_unix_ms(),
            )?,
            attestor,
        )?;
        Ok(FindingPoolDebitReceipt {
            purchase_id: debit.purchase_id().to_string(),
            allocation_id: debit.allocation_id().to_string(),
            allocation_body_ref,
            amount_units: debit.debit_amount_units(),
            currency: debit.currency().to_string(),
            state: FindingPoolDebitState::Reserved,
            reserved_after_units: reserved_after,
            spent_after_units: spent,
            remaining_after_units: remaining_units(
                debit.signed_amount_units(),
                reserved_after,
                spent,
            )?,
            replayed: false,
        })
    }
}

/// Keep the time floor and bounded cleanup if the fresh debit exceeds capacity
/// or its attestation fails. Only the new reservation is inside this savepoint.
/// Any savepoint failure aborts the writer rather than committing partial work.
fn finish_new_debit(
    transaction: AnchoredLedgerTransaction<'_>,
    preserve_progress: bool,
    reserve: impl FnOnce(
        &rusqlite::Transaction<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError>,
) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
    if !preserve_progress {
        let receipt = reserve(&transaction)?;
        transaction.commit()?;
        return Ok(receipt);
    }
    transaction
        .execute_batch("SAVEPOINT finding_pool_reservation")
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let result = reserve(&transaction);
    if result.is_err() {
        transaction
            .execute_batch("ROLLBACK TO SAVEPOINT finding_pool_reservation")
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    }
    transaction
        .execute_batch("RELEASE SAVEPOINT finding_pool_reservation")
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    transaction.commit()?;
    result
}

fn purchase_exists(
    connection: &rusqlite::Connection,
    purchase_id: &str,
) -> Result<bool, FindingPoolLedgerError> {
    connection
        .query_row(
            "SELECT 1 FROM finding_pool_debits WHERE purchase_id = ?1 LIMIT 1",
            [purchase_id],
            |_| Ok(()),
        )
        .optional()
        .map(|row| row.is_some())
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
}

impl FindingPoolLedger for SqliteFindingPoolLedger {
    fn contains_purchase(&self, purchase_id: &str) -> Result<bool, FindingPoolLedgerError> {
        let connection = self.connection()?;
        purchase_exists(&connection, purchase_id)
    }

    fn replay_debit(
        &self,
        replay: &AuthorizedFindingPoolDebitReplay,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let connection = self.connection()?;
        let stored = connection
            .query_row(
                "SELECT d.allocation_body_ref, a.allocation_id, \
                        d.debit_request_binding_sha256, d.tenant_id, d.amount_units, \
                        d.currency, d.state, d.reserved_after_units, \
                        d.spent_after_units, a.signed_amount_units, a.purchaser_key_id \
                 FROM finding_pool_debits d \
                 JOIN finding_pool_allocations a \
                   ON a.allocation_body_ref = d.allocation_body_ref \
                 WHERE d.purchase_id = ?1",
                [replay.purchase_id()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
            .ok_or(FindingPoolLedgerError::ReservationMissing)?;
        let allocation_body_ref = parse_body_ref(&stored.0)?;
        if allocation_body_ref != replay.allocation_body_ref()
            || stored.10 != replay.purchaser_key().id().to_hex()
            || stored.2 != replay.debit_request_binding_sha256()
            || stored.3.as_deref() != replay.tenant_id()
        {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        let amount = parse_units(&stored.4, "debit.amount_units")?;
        let state = parse_state(&stored.6)?;
        let reserved_after = parse_units(&stored.7, "debit.reserved_after_units")?;
        let spent_after = parse_units(&stored.8, "debit.spent_after_units")?;
        let signed = parse_units(&stored.9, "signed_amount_units")?;
        Ok(FindingPoolDebitReceipt {
            purchase_id: replay.purchase_id().to_owned(),
            allocation_id: stored.1,
            allocation_body_ref,
            amount_units: amount,
            currency: stored.5,
            state,
            reserved_after_units: reserved_after,
            spent_after_units: spent_after,
            remaining_after_units: remaining_units(signed, reserved_after, spent_after)?,
            replayed: true,
        })
    }

    fn list_claimed_admission_operations(
        &self,
        after_operation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, FindingPoolLedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).map_err(|_| {
            FindingPoolLedgerError::Storage(
                "finding pool claimed-operation page limit exceeds SQLite range".to_owned(),
            )
        })?;
        let connection = self.connection()?;
        let mut statement = connection
            .prepare(
                "SELECT durable_admission_operation_id \
                 FROM finding_pool_debits \
                 WHERE state = 'reserved' \
                   AND claimed_at_unix_ms IS NOT NULL \
                   AND durable_admission_operation_id IS NOT NULL \
                   AND (?1 IS NULL OR durable_admission_operation_id > ?1) \
                 ORDER BY durable_admission_operation_id ASC \
                 LIMIT ?2",
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        let rows = statement
            .query_map(params![after_operation_id, limit], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
    }

    fn debit(
        &self,
        debit: &AuthorizedFindingPoolDebit,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        if debit.ledger_domain() != self.ledger_domain {
            return Err(FindingPoolLedgerError::LedgerDomainMismatch);
        }
        self.with_debit(
            &DebitMatch::from(debit),
            || {
                (
                    debit.debit_requested_at_unix_ms(),
                    debit.allocation_expires_at_unix_ms(),
                )
            },
            attestor,
            |transaction| self.reserve_new_debit(transaction, debit, attestor),
        )
    }

    fn claim(
        &self,
        claim: &AuthorizedFindingPoolClaim,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        let stored = transaction
            .query_row(
                "SELECT allocation_body_ref, tenant_id, finding_id, listing_id, \
                        reservation_id, authoritative_payment_operation_id, \
                        accepted_bid_envelope_sha256, venue_admission_envelope_sha256, \
                        amount_units, currency, state, claim_deadline_unix_ms, \
                        claimed_at_unix_ms, durable_admission_operation_id \
                 FROM finding_pool_debits WHERE purchase_id = ?1",
                [claim.purchase_id()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, Option<String>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
            .ok_or(FindingPoolLedgerError::ReservationMissing)?;
        let allocation_body_ref = parse_body_ref(&stored.0)?;
        let amount = parse_units(&stored.8, "debit.amount_units")?;
        let state = parse_state(&stored.10)?;
        let claim_deadline = parse_units(&stored.11, "debit.claim_deadline_unix_ms")?;
        if allocation_body_ref != claim.allocation_body_ref()
            || stored.1.as_deref() != claim.tenant_id()
            || stored.2 != claim.finding_id()
            || stored.3 != claim.listing_id()
            || stored.4 != claim.reservation_id()
            || stored.5 != claim.authoritative_payment_operation_id()
            || stored.6 != claim.accepted_bid_envelope_sha256()
            || stored.7 != claim.venue_admission_envelope_sha256()
            || amount != claim.amount_units()
            || stored.9 != claim.currency()
        {
            return Err(FindingPoolLedgerError::ReplayConflict);
        }
        if state != FindingPoolDebitState::Reserved {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        if let Some(claimed_at) = stored.12 {
            parse_units(&claimed_at, "debit.claimed_at_unix_ms")?;
            if stored.13.as_deref() != Some(claim.durable_admission_operation_id()) {
                return Err(FindingPoolLedgerError::ReplayConflict);
            }
            transaction
                .commit()
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            return Ok(());
        }
        if claim.claimed_at_unix_ms() >= claim_deadline {
            reclaim_expired_unclaimed(
                self,
                &transaction,
                &allocation_body_ref,
                claim.claimed_at_unix_ms(),
                Some(claim.purchase_id()),
                attestor,
            )?;
            transaction
                .commit()
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            return Err(FindingPoolLedgerError::ClaimDeadlineElapsed);
        }
        let changed = transaction
            .execute(
                "UPDATE finding_pool_debits SET claimed_at_unix_ms = ?2, \
                        durable_admission_operation_id = ?3 \
                 WHERE purchase_id = ?1 AND state = 'reserved' \
                   AND claimed_at_unix_ms IS NULL \
                   AND durable_admission_operation_id IS NULL",
                params![
                    claim.purchase_id(),
                    claim.claimed_at_unix_ms().to_string(),
                    claim.durable_admission_operation_id(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant("reservation claim compare-and-set failed"));
        }
        record_mutation_receipt(
            self,
            &transaction,
            mutation_for_purchase(
                &transaction,
                claim.purchase_id(),
                FindingPoolMutationKind::Claim,
                claim.claimed_at_unix_ms(),
            )?,
            attestor,
        )?;
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
    }

    fn release_claimed_before_dispatch(
        &self,
        release: &AuthorizedFindingPoolRecoveryRelease,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        let stored = transaction
            .query_row(
                "SELECT d.purchase_id, d.allocation_body_ref, d.state, \
                        d.amount_units, d.reserved_after_units, d.spent_after_units, \
                        a.signed_amount_units, a.reserved_units, a.spent_units, \
                        d.claimed_at_unix_ms \
                 FROM finding_pool_debits d \
                 JOIN finding_pool_allocations a \
                   ON a.allocation_body_ref = d.allocation_body_ref \
                 WHERE d.durable_admission_operation_id = ?1",
                [release.durable_admission_operation_id()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, Option<String>>(9)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        let Some(stored) = stored else {
            transaction
                .commit()
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            return Ok(());
        };
        let allocation_body_ref = parse_body_ref(&stored.1)?;
        let state = parse_state(&stored.2)?;
        if state != FindingPoolDebitState::Reserved {
            if state != FindingPoolDebitState::Released {
                return Err(FindingPoolLedgerError::TerminalConflict);
            }
            transaction
                .commit()
                .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
            return Ok(());
        }
        if stored.9.is_none() {
            return Err(invariant(
                "durable admission binding identifies an unclaimed reservation",
            ));
        }
        let amount = parse_units(&stored.3, "debit.amount_units")?;
        let signed = parse_units(&stored.6, "signed_amount_units")?;
        let current_reserved = parse_units(&stored.7, "reserved_units")?;
        let current_spent = parse_units(&stored.8, "spent_units")?;
        let reserved_after = current_reserved
            .checked_sub(amount)
            .ok_or_else(|| invariant("claimed reservation exceeds allocation reserved amount"))?;
        remaining_units(signed, reserved_after, current_spent)?;
        let changed = transaction
            .execute(
                "UPDATE finding_pool_allocations SET reserved_units = ?2 \
                 WHERE allocation_body_ref = ?1 \
                   AND reserved_units = ?3 AND spent_units = ?4",
                params![
                    allocation_body_ref.to_hex(),
                    reserved_after.to_string(),
                    current_reserved.to_string(),
                    current_spent.to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant(
                "pre-dispatch claim release allocation compare-and-set failed",
            ));
        }
        let changed = transaction
            .execute(
                "UPDATE finding_pool_debits \
                 SET state = 'released', reserved_after_units = ?2, spent_after_units = ?3 \
                 WHERE purchase_id = ?1 AND state = 'reserved' \
                   AND durable_admission_operation_id = ?4",
                params![
                    stored.0,
                    reserved_after.to_string(),
                    current_spent.to_string(),
                    release.durable_admission_operation_id(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant(
                "pre-dispatch claim release compare-and-set failed",
            ));
        }
        record_mutation_receipt(
            self,
            &transaction,
            mutation_for_purchase(
                &transaction,
                &stored.0,
                FindingPoolMutationKind::Release,
                release.released_at_unix_ms(),
            )?,
            attestor,
        )?;
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
    }

    fn finalize_claimed_after_unknown_dispatch(
        &self,
        terminal: &AuthorizedFindingPoolUnknownDispatchTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<(), FindingPoolLedgerError> {
        finalize_claimed_after_unknown_dispatch_by_operation(
            self,
            terminal.durable_admission_operation_id(),
            terminal.finalized_at_unix_ms(),
            attestor,
        )
    }

    fn lookup_delivery_terminal(
        &self,
        expected: &FindingPoolTerminalBinding<'_>,
    ) -> Result<FindingPoolTerminalState, FindingPoolLedgerError> {
        delivery::lookup(self, expected)
    }

    fn settle(
        &self,
        terminal: &AuthorizedFindingPoolTerminal,
        attestor: &FindingPoolMutationAttestor<'_>,
    ) -> Result<FindingPoolDebitReceipt, FindingPoolLedgerError> {
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        // Recheck the complete claim and its retained signed evidence under
        // the writer lock. A prior read cannot authorize this transition.
        let delivery::StoredDelivery {
            receipt,
            target,
            signed,
            current_reserved,
            current_spent,
        } = delivery::load(self, &transaction, &delivery::Binding::from(terminal))?;
        if receipt.state != FindingPoolDebitState::Reserved {
            // Dropping the transaction preserves even the anchor generation.
            return Ok(receipt);
        }
        let (occurred_at_unix_ms, _) =
            advance_time_floor(&transaction, terminal.occurred_at_unix_ms())?;
        let amount = receipt.amount_units;
        let reserved_after = current_reserved
            .checked_sub(amount)
            .ok_or_else(|| invariant("reservation exceeds allocation reserved amount"))?;
        let spent_after = match target {
            FindingPoolDebitState::Finalized => current_spent
                .checked_add(amount)
                .ok_or(FindingPoolLedgerError::AmountExceeded)?,
            FindingPoolDebitState::Released => current_spent,
            FindingPoolDebitState::Reserved => {
                return Err(invariant("terminal target remained reserved"));
            }
        };
        remaining_units(signed, reserved_after, spent_after)?;
        let changed = transaction
            .execute(
                "UPDATE finding_pool_allocations \
                 SET reserved_units = ?2, spent_units = ?3 \
                 WHERE allocation_body_ref = ?1 \
                   AND reserved_units = ?4 AND spent_units = ?5",
                params![
                    receipt.allocation_body_ref.to_hex(),
                    reserved_after.to_string(),
                    spent_after.to_string(),
                    current_reserved.to_string(),
                    current_spent.to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant("allocation terminal compare-and-set failed"));
        }
        let changed = transaction
            .execute(
                "UPDATE finding_pool_debits \
                 SET state = ?2, reserved_after_units = ?3, spent_after_units = ?4 \
                 WHERE purchase_id = ?1 AND state = 'reserved' \
                   AND claimed_at_unix_ms IS NOT NULL \
                   AND durable_admission_operation_id = ?5",
                params![
                    terminal.purchase_id(),
                    state_text(target),
                    reserved_after.to_string(),
                    spent_after.to_string(),
                    terminal.durable_admission_operation_id(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant("reservation terminal compare-and-set failed"));
        }
        let mutation_kind = match terminal.decision() {
            FindingPoolTerminalDecision::Finalize => FindingPoolMutationKind::Finalize,
            FindingPoolTerminalDecision::Release => FindingPoolMutationKind::Release,
        };
        record_mutation_receipt(
            self,
            &transaction,
            mutation_for_purchase(
                &transaction,
                terminal.purchase_id(),
                mutation_kind,
                occurred_at_unix_ms,
            )?,
            attestor,
        )?;
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        Ok(FindingPoolDebitReceipt {
            state: target,
            reserved_after_units: reserved_after,
            spent_after_units: spent_after,
            remaining_after_units: remaining_units(signed, reserved_after, spent_after)?,
            replayed: false,
            ..receipt
        })
    }

    fn claim_pending_mutation_receipts(
        &self,
        claimant_id: &str,
        claimed_at_unix_ms: u64,
        lease_ms: u64,
        limit: usize,
    ) -> Result<Vec<ChioReceipt>, FindingPoolLedgerError> {
        claim_pending_mutation_receipts(self, claimant_id, claimed_at_unix_ms, lease_ms, limit)
    }

    fn acknowledge_mutation_receipt(
        &self,
        receipt_id: &str,
        claimant_id: &str,
        acknowledged_at_unix_ms: u64,
    ) -> Result<(), FindingPoolLedgerError> {
        acknowledge_mutation_receipt(self, receipt_id, claimant_id, acknowledged_at_unix_ms)
    }

    fn has_pending_mutation_receipts(&self) -> Result<bool, FindingPoolLedgerError> {
        has_pending_mutation_receipts(self)
    }
}

fn finalize_claimed_after_unknown_dispatch_by_operation(
    ledger: &SqliteFindingPoolLedger,
    durable_admission_operation_id: &str,
    finalized_at_unix_ms: u64,
    attestor: &FindingPoolMutationAttestor<'_>,
) -> Result<(), FindingPoolLedgerError> {
    let mut connection = ledger.connection()?;
    let transaction = ledger.transaction(&mut connection)?;
    let stored = transaction
        .query_row(
            "SELECT d.purchase_id, d.allocation_body_ref, d.state, \
                    d.amount_units, d.reserved_after_units, d.spent_after_units, \
                    a.signed_amount_units, a.reserved_units, a.spent_units, \
                    d.claimed_at_unix_ms \
             FROM finding_pool_debits d \
             JOIN finding_pool_allocations a \
               ON a.allocation_body_ref = d.allocation_body_ref \
             WHERE d.durable_admission_operation_id = ?1",
            [durable_admission_operation_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let Some(stored) = stored else {
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        return Ok(());
    };
    let allocation_body_ref = parse_body_ref(&stored.1)?;
    let state = parse_state(&stored.2)?;
    let amount = parse_units(&stored.3, "debit.amount_units")?;
    let recorded_reserved_after = parse_units(&stored.4, "debit.reserved_after_units")?;
    let recorded_spent_after = parse_units(&stored.5, "debit.spent_after_units")?;
    let signed = parse_units(&stored.6, "signed_amount_units")?;
    let claimed_at = stored.9.as_deref().ok_or_else(|| {
        invariant("outcome-unknown durable admission identifies an unclaimed reservation")
    })?;
    parse_units(claimed_at, "debit.claimed_at_unix_ms")?;
    if state != FindingPoolDebitState::Reserved {
        if state != FindingPoolDebitState::Finalized {
            return Err(FindingPoolLedgerError::TerminalConflict);
        }
        // These are the immutable post-transition counters recorded on this
        // debit. Allocation-wide counters may have advanced through unrelated
        // later debits and must not participate in exact replay.
        remaining_units(signed, recorded_reserved_after, recorded_spent_after)?;
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        return Ok(());
    }
    let current_reserved = parse_units(&stored.7, "reserved_units")?;
    let current_spent = parse_units(&stored.8, "spent_units")?;
    let reserved_after = current_reserved
        .checked_sub(amount)
        .ok_or_else(|| invariant("claimed reservation exceeds allocation reserved amount"))?;
    let spent_after = current_spent
        .checked_add(amount)
        .ok_or(FindingPoolLedgerError::AmountExceeded)?;
    remaining_units(signed, reserved_after, spent_after)?;
    let changed = transaction
        .execute(
            "UPDATE finding_pool_allocations \
             SET reserved_units = ?2, spent_units = ?3 \
             WHERE allocation_body_ref = ?1 \
               AND reserved_units = ?4 AND spent_units = ?5",
            params![
                allocation_body_ref.to_hex(),
                reserved_after.to_string(),
                spent_after.to_string(),
                current_reserved.to_string(),
                current_spent.to_string(),
            ],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    if changed != 1 {
        return Err(invariant(
            "outcome-unknown allocation finalization compare-and-set failed",
        ));
    }
    let changed = transaction
        .execute(
            "UPDATE finding_pool_debits \
             SET state = 'finalized', reserved_after_units = ?2, spent_after_units = ?3 \
             WHERE purchase_id = ?1 AND state = 'reserved' \
               AND durable_admission_operation_id = ?4",
            params![
                stored.0,
                reserved_after.to_string(),
                spent_after.to_string(),
                durable_admission_operation_id,
            ],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    if changed != 1 {
        return Err(invariant(
            "outcome-unknown reservation finalization compare-and-set failed",
        ));
    }
    record_mutation_receipt(
        ledger,
        &transaction,
        mutation_for_purchase(
            &transaction,
            &stored.0,
            FindingPoolMutationKind::Finalize,
            finalized_at_unix_ms,
        )?,
        attestor,
    )?;
    transaction
        .commit()
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
}

/// Advance within the caller's writer snapshot. The flag indicates whether
/// the caller has a changed floor to commit alongside its transition.
fn advance_time_floor(
    transaction: &rusqlite::Transaction<'_>,
    observed_unix_ms: u64,
) -> Result<(u64, bool), FindingPoolLedgerError> {
    if observed_unix_ms == 0 {
        return Err(FindingPoolLedgerError::Clock(ClockError::Unavailable));
    }
    let encoded = transaction
        .query_row(
            "SELECT trusted_time_high_water_unix_ms \
                 FROM finding_pool_ledger_metadata WHERE singleton = 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let current = parse_units(&encoded, "trusted_time_high_water_unix_ms")?;
    let trusted = current.max(observed_unix_ms);
    if trusted == current {
        return Ok((current, false));
    }
    let changed = transaction
        .execute(
            "UPDATE finding_pool_ledger_metadata \
                 SET trusted_time_high_water_unix_ms = ?1 \
                 WHERE singleton = 1 AND trusted_time_high_water_unix_ms = ?2",
            params![trusted.to_string(), encoded],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    if changed != 1 {
        return Err(invariant(
            "finding pool trusted-time compare-and-set failed",
        ));
    }
    Ok((trusted, true))
}

impl QualifiedFindingPoolLedger for SqliteFindingPoolLedger {
    fn debit_authority_resolver(&self) -> &dyn FindingPoolDebitAuthorityResolver {
        self.debit_authorities.as_ref()
    }

    fn ledger_domain(&self) -> &str {
        &self.ledger_domain
    }

    fn ledger_store_binding_sha256(&self) -> &str {
        &self.ledger_store_binding_sha256
    }

    fn advance_trusted_time_floor(
        &self,
        observed_unix_ms: u64,
    ) -> Result<u64, FindingPoolLedgerError> {
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        let (trusted, advanced) = advance_time_floor(&transaction, observed_unix_ms)?;
        if advanced {
            transaction.commit()?;
        }
        Ok(trusted)
    }

    fn observe_expired_debit(
        &self,
        purchase_id: &str,
        observed_unix_ms: u64,
    ) -> Result<bool, FindingPoolLedgerError> {
        // The host already verified the fresh signed request. An intervening
        // winner selects historical verification, never a debit or a clock write.
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        if purchase_exists(&transaction, purchase_id)? {
            return Ok(true);
        }
        let (_, advanced) = advance_time_floor(&transaction, observed_unix_ms)?;
        if advanced {
            transaction.commit()?;
        }
        Ok(false)
    }

    fn bind_receipt_authority(&self, authority: &PublicKey) -> Result<(), FindingPoolLedgerError> {
        self.install_receipt_authority(authority, None)
    }

    fn bind_receipt_configuration(
        &self,
        authority: &PublicKey,
        receipt_sink_id: &str,
    ) -> Result<(), FindingPoolLedgerError> {
        self.install_receipt_authority(authority, Some(receipt_sink_id))
    }

    fn bind_receipt_sink(&self, receipt_sink_id: &str) -> Result<(), FindingPoolLedgerError> {
        validate_receipt_sink_id(receipt_sink_id)?;
        let mut connection = self.connection()?;
        let transaction = self.transaction(&mut connection)?;
        transaction
            .execute(
                "UPDATE finding_pool_ledger_metadata SET receipt_sink_id = ?1 \
                 WHERE singleton = 1 AND receipt_sink_id IS NULL",
                [receipt_sink_id],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        let persisted = transaction
            .query_row(
                "SELECT receipt_sink_id FROM finding_pool_ledger_metadata WHERE singleton = 1",
                [],
                |row| row.get::<_, Option<String>>(0),
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if persisted.as_deref() != Some(receipt_sink_id) {
            return Err(FindingPoolLedgerError::ReceiptSinkMismatch);
        }
        transaction
            .commit()
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))
    }
}

fn validate_ledger_domain(ledger_domain: &str) -> Result<(), FindingPoolLedgerError> {
    if ledger_domain.is_empty()
        || ledger_domain.len() > 512
        || !ledger_domain
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        || !ledger_domain.bytes().any(|byte| byte != b' ')
    {
        Err(FindingPoolLedgerError::Storage(
            "qualified finding pool ledger domain is invalid".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn validate_receipt_sink_id(receipt_sink_id: &str) -> Result<(), FindingPoolLedgerError> {
    if receipt_sink_id.is_empty()
        || receipt_sink_id.len() > 512
        || !receipt_sink_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        Err(FindingPoolLedgerError::InvalidReceiptSink)
    } else {
        Ok(())
    }
}

fn bind_ledger_domain(
    connection: &rusqlite::Connection,
    ledger_domain: &str,
) -> Result<(), FindingPoolLedgerError> {
    connection
        .execute(
            "INSERT OR IGNORE INTO finding_pool_ledger_metadata (singleton, ledger_domain) \
             VALUES (1, ?1)",
            [ledger_domain],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let persisted = connection
        .query_row(
            "SELECT ledger_domain FROM finding_pool_ledger_metadata WHERE singleton = 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    if persisted != ledger_domain {
        return Err(FindingPoolLedgerError::LedgerDomainMismatch);
    }
    Ok(())
}

fn mutation_for_purchase(
    transaction: &rusqlite::Transaction<'_>,
    purchase_id: &str,
    kind: FindingPoolMutationKind,
    occurred_at_unix_ms: u64,
) -> Result<FindingPoolMutation, FindingPoolLedgerError> {
    let stored = transaction
        .query_row(
            "SELECT d.purchase_id, d.tenant_id, a.allocation_id, \
                    d.allocation_envelope_sha256, d.amount_units, d.currency, d.state, a.reserved_units, \
                    a.spent_units, a.signed_amount_units, \
                    d.durable_admission_operation_id \
             FROM finding_pool_debits d \
             JOIN finding_pool_allocations a \
               ON a.allocation_body_ref = d.allocation_body_ref \
             WHERE d.purchase_id = ?1",
            [purchase_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            },
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    let amount = parse_units(&stored.4, "debit.amount_units")?;
    let reserved = parse_units(&stored.7, "reserved_units")?;
    let spent = parse_units(&stored.8, "spent_units")?;
    let signed = parse_units(&stored.9, "signed_amount_units")?;
    Ok(FindingPoolMutation {
        schema: FINDING_POOL_MUTATION_SCHEMA_V1.to_string(),
        kind,
        purchase_id: stored.0,
        tenant_id: stored.1,
        allocation_id: stored.2,
        allocation_envelope_sha256: stored.3,
        amount_units: amount.to_string(),
        currency: stored.5,
        state: parse_state(&stored.6)?,
        reserved_after_units: reserved.to_string(),
        spent_after_units: spent.to_string(),
        remaining_after_units: remaining_units(signed, reserved, spent)?.to_string(),
        occurred_at_unix_ms: occurred_at_unix_ms.to_string(),
        durable_admission_operation_id: stored.10,
    })
}

fn verify_mutation_receipt(
    pinned: &PublicKey,
    mutation: &FindingPoolMutation,
    receipt: &ChioReceipt,
) -> Result<(), FindingPoolLedgerError> {
    if receipt.signer != pinned.id() {
        return Err(FindingPoolLedgerError::ReceiptAuthorityMismatch);
    }
    let body = receipt.body();
    body.validate_signable_semantics()
        .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
    let expected_id = chio_receipt_id(&body)
        .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
    if receipt.id != expected_id {
        return Err(FindingPoolLedgerError::Receipt(
            "mutation receipt id does not match its body".to_owned(),
        ));
    }
    verify_wrapped(
        pinned,
        MUTATION_RECEIPT_SCHEMA,
        &ChioReceiptSigningBody::from(&body),
        &receipt.signature,
    )
    .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;

    let expected_parameters = serde_json::to_value(mutation)
        .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
    let expected_content = chio_core::canonical::canonical_json_bytes(mutation)
        .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
    let expected_content_hash = chio_core::crypto::sha256_hex(&expected_content);
    if mutation.schema != FINDING_POOL_MUTATION_SCHEMA_V1
        || receipt.capability_id != mutation.allocation_envelope_sha256
        || receipt.tenant_id.as_deref() != mutation.tenant_id.as_deref()
        || receipt.tool_server != "chio-kernel"
        || receipt.tool_name != "finding_pool_mutation"
        || receipt.decision != Some(chio_core::receipt::decision::Decision::Allow)
        || receipt.timestamp
            != parse_units(
                &mutation.occurred_at_unix_ms,
                "mutation.occurred_at_unix_ms",
            )? / 1_000
        || !matches!(receipt.action.verify_hash(), Ok(true))
        || receipt.action.parameters != expected_parameters
        || receipt.content_hash != expected_content_hash
        || receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("finding_pool_mutation"))
            != Some(&expected_parameters)
    {
        return Err(FindingPoolLedgerError::Receipt(
            "signed mutation receipt does not bind the committed transition".to_string(),
        ));
    }
    Ok(())
}

fn record_mutation_receipt(
    ledger: &SqliteFindingPoolLedger,
    transaction: &rusqlite::Transaction<'_>,
    mutation: FindingPoolMutation,
    attestor: &FindingPoolMutationAttestor<'_>,
) -> Result<(), FindingPoolLedgerError> {
    let pinned = ledger.mutation_receipt_pin(transaction)?;
    let receipt = attestor(&mutation)?;
    verify_mutation_receipt(pinned, &mutation, &receipt)?;
    let receipt_json = String::from_utf8(
        chio_core::canonical::canonical_json_bytes(&receipt)
            .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?,
    )
    .map_err(|error| FindingPoolLedgerError::Receipt(error.to_string()))?;
    let last_delivery_sequence = transaction
        .query_row(
            "SELECT MAX(delivery_sequence) FROM finding_pool_receipt_outbox",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
        .unwrap_or(0);
    let delivery_sequence = last_delivery_sequence
        .checked_add(1)
        .ok_or_else(|| invariant("mutation receipt delivery sequence overflowed"))?;
    transaction
        .execute(
            "INSERT INTO finding_pool_receipt_outbox (\
                receipt_id, purchase_id, allocation_envelope_sha256, mutation_kind, \
                signed_receipt_json, occurred_at_unix_ms, acknowledged_at_unix_ms, \
                delivery_sequence\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![
                receipt.id,
                mutation.purchase_id,
                mutation.allocation_envelope_sha256,
                mutation_kind_text(mutation.kind),
                receipt_json,
                mutation.occurred_at_unix_ms,
                delivery_sequence,
            ],
        )
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
    Ok(())
}

const fn mutation_kind_text(kind: FindingPoolMutationKind) -> &'static str {
    match kind {
        FindingPoolMutationKind::Reserve => "reserve",
        FindingPoolMutationKind::Claim => "claim",
        FindingPoolMutationKind::Finalize => "finalize",
        FindingPoolMutationKind::Release => "release",
        FindingPoolMutationKind::ExpiredRelease => "expired_release",
    }
}

fn reclaim_expired_unclaimed(
    ledger: &SqliteFindingPoolLedger,
    transaction: &rusqlite::Transaction<'_>,
    allocation_body_ref: &SignedBodyRef,
    trusted_now_unix_ms: u64,
    required_purchase_id: Option<&str>,
    attestor: &FindingPoolMutationAttestor<'_>,
) -> Result<bool, FindingPoolLedgerError> {
    let allocation_ref_hex = allocation_body_ref.to_hex();
    let Some((signed_text, reserved_text, spent_text)) = transaction
        .query_row(
            "SELECT signed_amount_units, reserved_units, spent_units \
             FROM finding_pool_allocations WHERE allocation_body_ref = ?1",
            [&allocation_ref_hex],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?
    else {
        return Ok(false);
    };
    let signed = parse_units(&signed_text, "signed_amount_units")?;
    let original_reserved = parse_units(&reserved_text, "reserved_units")?;
    let spent = parse_units(&spent_text, "spent_units")?;
    let expired = expired_unclaimed_reservations(
        transaction,
        allocation_body_ref,
        trusted_now_unix_ms,
        required_purchase_id,
    )?;
    if expired.is_empty() {
        return Ok(false);
    }
    let mut current_reserved = original_reserved;
    for (purchase_id, amount) in expired {
        let reserved_after = current_reserved
            .checked_sub(amount)
            .ok_or_else(|| invariant("expired reservation exceeds allocation reserve"))?;
        remaining_units(signed, reserved_after, spent)?;
        let changed = transaction
            .execute(
                "UPDATE finding_pool_allocations SET reserved_units = ?2 \
                 WHERE allocation_body_ref = ?1 AND reserved_units = ?3 \
                   AND spent_units = ?4",
                params![
                    allocation_ref_hex,
                    reserved_after.to_string(),
                    current_reserved.to_string(),
                    spent.to_string(),
                ],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant(
                "expired reservation allocation compare-and-set failed",
            ));
        }
        let changed = transaction
            .execute(
                "UPDATE finding_pool_debits \
                 SET state = 'released', reserved_after_units = ?2, spent_after_units = ?3 \
                 WHERE purchase_id = ?1 AND state = 'reserved' \
                   AND claimed_at_unix_ms IS NULL",
                params![purchase_id, reserved_after.to_string(), spent.to_string(),],
            )
            .map_err(|error| FindingPoolLedgerError::Storage(error.to_string()))?;
        if changed != 1 {
            return Err(invariant("expired reservation compare-and-set failed"));
        }
        record_mutation_receipt(
            ledger,
            transaction,
            mutation_for_purchase(
                transaction,
                &purchase_id,
                FindingPoolMutationKind::ExpiredRelease,
                trusted_now_unix_ms,
            )?,
            attestor,
        )?;
        current_reserved = reserved_after;
    }
    Ok(true)
}

fn parse_body_ref(value: &str) -> Result<SignedBodyRef, FindingPoolLedgerError> {
    SignedBodyRef::from_hex(value).map_err(|_| invariant("invalid allocation body reference"))
}

fn parse_state(value: &str) -> Result<FindingPoolDebitState, FindingPoolLedgerError> {
    match value {
        "reserved" => Ok(FindingPoolDebitState::Reserved),
        "finalized" => Ok(FindingPoolDebitState::Finalized),
        "released" => Ok(FindingPoolDebitState::Released),
        _ => Err(invariant("stored reservation state is invalid")),
    }
}

const fn state_text(state: FindingPoolDebitState) -> &'static str {
    match state {
        FindingPoolDebitState::Reserved => "reserved",
        FindingPoolDebitState::Finalized => "finalized",
        FindingPoolDebitState::Released => "released",
    }
}

fn remaining_units(signed: u64, reserved: u64, spent: u64) -> Result<u64, FindingPoolLedgerError> {
    let encumbered = reserved
        .checked_add(spent)
        .ok_or(FindingPoolLedgerError::AmountExceeded)?;
    signed
        .checked_sub(encumbered)
        .ok_or(FindingPoolLedgerError::AmountExceeded)
}

fn require_terminal_claim_binding(
    claimed_at_unix_ms: Option<&str>,
    durable_admission_operation_id: Option<&str>,
    expected_operation_id: &str,
) -> Result<u64, FindingPoolLedgerError> {
    let claimed_at_unix_ms = claimed_at_unix_ms.ok_or(FindingPoolLedgerError::TerminalConflict)?;
    let claimed_at = parse_units(claimed_at_unix_ms, "debit.claimed_at_unix_ms")?;
    if durable_admission_operation_id != Some(expected_operation_id) {
        return Err(FindingPoolLedgerError::TerminalConflict);
    }
    Ok(claimed_at)
}

fn invariant(message: &str) -> FindingPoolLedgerError {
    FindingPoolLedgerError::Storage(format!("finding pool ledger invariant failed: {message}"))
}

fn parse_units(value: &str, field: &str) -> Result<u64, FindingPoolLedgerError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(FindingPoolLedgerError::Storage(format!(
            "stored {field} is not a canonical u64"
        )));
    }
    value.parse::<u64>().map_err(|error| {
        FindingPoolLedgerError::Storage(format!("stored {field} is invalid: {error}"))
    })
}

#[cfg(test)]
mod tests;
