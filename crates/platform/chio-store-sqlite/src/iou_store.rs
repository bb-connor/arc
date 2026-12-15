// tenant-read-contract: iou_envelope; class=administrative; principal=settlement-worker
// Contracts: docs/security/trust-boundary-inventory.json
//! SQLite-backed persistence for IOU envelopes.
//!
//! The `iou_envelope` table is keyed by `receipt_id` so a finalized
//! receipt maps to exactly one row. Re-processing the same finalized
//! receipt is idempotent: a byte-identical envelope returns `Ok(false)`;
//! a different envelope returns [`IouEnvelopeStoreError::Conflict`].

use std::sync::Arc;

use chio_core::canonical::canonical_json_bytes;
use chio_core::crypto::RoleKeyResolver;
use chio_credit::{IouEnvelope, IouEnvelopeStore, IouEnvelopeStoreError};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};

use crate::receipt_store::{receipt_pool_connection, verify_rollback, ReceiptSinkQualification};

const MAX_IOU_ENVELOPE_BYTES: usize = 1024 * 1024;

/// IOU table schema used during receipt database creation.
pub(crate) const IOU_ENVELOPE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS iou_envelope (
    receipt_id TEXT PRIMARY KEY,
    iou_id TEXT NOT NULL,
    receipt_timestamp INTEGER NOT NULL,
    tenant_id TEXT,
    amount_units INTEGER NOT NULL,
    currency TEXT NOT NULL,
    issuer_key_id TEXT NOT NULL CHECK (
        typeof(issuer_key_id) = 'text'
        AND length(issuer_key_id) = 64
        AND instr(issuer_key_id, char(0)) = 0
        AND octet_length(issuer_key_id) = 64
        AND issuer_key_id NOT GLOB '*[^0-9a-f]*'
    ),
    canonical_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iou_envelope_receipt_timestamp
    ON iou_envelope(receipt_timestamp);
CREATE INDEX IF NOT EXISTS idx_iou_envelope_tenant
    ON iou_envelope(tenant_id);
"#;

/// SQLite-backed [`IouEnvelopeStore`] implementation. Wraps an
/// existing connection pool from [`crate::SqliteReceiptStore`] so
/// IOU writes share the same SQLite database and journal mode.
pub struct SqliteIouEnvelopeStore {
    pool: Pool<SqliteConnectionManager>,
    /// Present when opened alongside a receipt store: all writes are
    /// serialized through the receipt store's single writer connection.
    /// `None` only for the standalone `open_with_pool` path.
    writer: Option<crate::receipt_store::WriterHandle>,
    rollback_anchor: Option<Arc<chio_rollback_anchor::RollbackGenerationAnchor>>,
    receipt_sink_qualification: Option<Arc<ReceiptSinkQualification>>,
    /// Enrolled Subject keys. An envelope is verified under these on every
    /// write and read, never under a key it carries.
    subject_keys: Arc<dyn RoleKeyResolver + Send + Sync>,
}

impl SqliteIouEnvelopeStore {
    /// Open a store backed by the same pool as a sibling receipt
    /// store. Validates the complete receipt schema.
    pub fn open_with_pool(
        pool: Pool<SqliteConnectionManager>,
        subject_keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Result<Self, IouEnvelopeStoreError> {
        let mut connection = pool
            .get()
            .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
        crate::receipt_store::validate_receipt_database(&mut connection)
            .map_err(receipt_error_to_iou)?;
        Ok(Self {
            pool,
            writer: None,
            rollback_anchor: None,
            receipt_sink_qualification: None,
            subject_keys,
        })
    }

    /// Construct the store sharing the connection pool of an
    /// existing [`crate::SqliteReceiptStore`]. The receipt store has
    /// already configured WAL / synchronous=FULL on every connection
    /// out of the pool, so no additional connection setup is needed.
    /// Writes are routed through the receipt store's writer handle so
    /// they serialize with receipt commits on the single writer
    /// connection; reads keep using the reader pool.
    pub fn open_alongside(
        store: &crate::SqliteReceiptStore,
        subject_keys: Arc<dyn RoleKeyResolver + Send + Sync>,
    ) -> Result<Self, IouEnvelopeStoreError> {
        let writer = store.writer_handle();
        let mut connection = store.connection().map_err(receipt_error_to_iou)?;
        crate::receipt_store::validate_receipt_database(&mut connection)
            .map_err(receipt_error_to_iou)?;
        Ok(Self {
            pool: store.pool.clone(),
            writer: Some(writer),
            rollback_anchor: store.rollback_anchor.clone(),
            receipt_sink_qualification: store.receipt_sink_qualification.clone(),
            subject_keys,
        })
    }

    fn connection(
        &self,
    ) -> Result<r2d2::PooledConnection<SqliteConnectionManager>, IouEnvelopeStoreError> {
        let connection =
            receipt_pool_connection(&self.pool, self.receipt_sink_qualification.as_deref())
                .map_err(receipt_error_to_iou)?;
        verify_rollback(&connection, self.rollback_anchor.as_deref(), false)
            .map_err(receipt_error_to_iou)?;
        Ok(connection)
    }
}

fn encode_envelope(
    envelope: &IouEnvelope,
    subject_keys: &dyn RoleKeyResolver,
) -> Result<Arc<[u8]>, IouEnvelopeStoreError> {
    verify_envelope(envelope, subject_keys)?;
    let canonical = canonical_json_bytes(envelope)
        .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
    if canonical.len() > MAX_IOU_ENVELOPE_BYTES {
        return Err(IouEnvelopeStoreError::Integrity("size limit"));
    }
    Ok(Arc::from(canonical.into_boxed_slice()))
}

fn decode_envelope(
    canonical: &str,
    subject_keys: &dyn RoleKeyResolver,
) -> Result<IouEnvelope, IouEnvelopeStoreError> {
    let envelope = chio_core::canonical::UntrustedJsonText::from_wire(
        canonical.as_bytes(),
        MAX_IOU_ENVELOPE_BYTES,
    )
    .and_then(|input| input.decode_canonical())
    .map_err(|_| IouEnvelopeStoreError::Integrity("canonical input"))?;
    verify_envelope(&envelope, subject_keys)?;
    Ok(envelope)
}

fn verify_envelope(
    envelope: &IouEnvelope,
    subject_keys: &dyn RoleKeyResolver,
) -> Result<(), IouEnvelopeStoreError> {
    envelope
        .clone()
        .verify(subject_keys)
        .map(|_| ())
        .map_err(|_| IouEnvelopeStoreError::Integrity("signature"))
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
)]
fn insert_envelope_on_connection(
    connection: &rusqlite::Connection,
    receipt_id: &str,
    iou_id: &str,
    receipt_ts: i64,
    tenant_id: Option<&str>,
    amount: i64,
    currency: &str,
    issuer_key_id: &str,
    canonical_str: &str,
) -> Result<bool, IouEnvelopeStoreError> {
    let inserted = connection
        .execute(
            r#"
            INSERT INTO iou_envelope (
                receipt_id,
                iou_id,
                receipt_timestamp,
                tenant_id,
                amount_units,
                currency,
                issuer_key_id,
                canonical_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(receipt_id) DO NOTHING
            "#,
            params![
                receipt_id,
                iou_id,
                receipt_ts,
                tenant_id,
                amount,
                currency,
                issuer_key_id,
                canonical_str,
            ],
        )
        .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
    if inserted == 1 {
        return Ok(true);
    }

    let existing = connection
        .query_row(
            "SELECT canonical_json FROM iou_envelope WHERE receipt_id = ?1",
            params![receipt_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
    match existing {
        Some(existing_canonical) if existing_canonical == canonical_str => Ok(false),
        Some(_) => Err(IouEnvelopeStoreError::Conflict(format!(
            "iou_envelope row for receipt_id={receipt_id} already exists with different bytes"
        ))),
        None => Err(IouEnvelopeStoreError::Backend(format!(
            "iou_envelope conflict for receipt_id={receipt_id} but no row was readable"
        ))),
    }
}

impl IouEnvelopeStore for SqliteIouEnvelopeStore {
    fn insert(&self, envelope: &IouEnvelope) -> Result<bool, IouEnvelopeStoreError> {
        let canonical_bytes = encode_envelope(envelope, self.subject_keys.as_ref())?;
        let canonical_str = std::str::from_utf8(&canonical_bytes)
            .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
        let issuer_key_id = envelope.signer.to_hex();
        let amount: i64 =
            envelope
                .body
                .amount_units
                .try_into()
                .map_err(|err: std::num::TryFromIntError| {
                    IouEnvelopeStoreError::Backend(err.to_string())
                })?;
        let receipt_ts: i64 = envelope.body.receipt_timestamp.try_into().map_err(
            |err: std::num::TryFromIntError| IouEnvelopeStoreError::Backend(err.to_string()),
        )?;

        match &self.writer {
            Some(writer) => {
                let receipt_id = envelope.body.receipt_id.clone();
                let iou_id = envelope.body.iou_id.clone();
                let tenant_id = envelope.body.tenant_id.clone();
                let currency = envelope.body.currency.clone();
                let issuer_key_id = issuer_key_id.clone();
                let canonical = canonical_str.to_string();
                writer
                    .run_write_anchored_metadata(move |connection| {
                        // Propagate the IOU insert result to the writer.
                        // Wrapping the inner result in `Ok(...)` would make the
                        // writer actor record EVERY insert as committed -
                        // refreshing `committed_total`/`last_commit_unix_ms` -
                        // even when the inner insert returned a conflict or
                        // backend error, so the receipt writer health telemetry
                        // would misreport failed IOU persistence. Surface the
                        // failure to the actor as a
                        // `ReceiptStoreError` (fail-closed) so it is counted as
                        // `failed_total`. The reverse mapping below restores the
                        // original `IouEnvelopeStoreError` variant for the caller,
                        // so a mismatched re-insert still returns `Conflict`
                        // exactly as the standalone path and the trait contract
                        // require.
                        insert_envelope_on_connection(
                            connection,
                            &receipt_id,
                            &iou_id,
                            receipt_ts,
                            tenant_id.as_deref(),
                            amount,
                            &currency,
                            &issuer_key_id,
                            &canonical,
                        )
                        .map_err(|err| match err {
                            IouEnvelopeStoreError::Schema(error) => {
                                chio_kernel::ReceiptStoreError::Schema(error)
                            }
                            IouEnvelopeStoreError::Integrity(rule) => {
                                chio_kernel::ReceiptStoreError::Canonical(rule.to_owned())
                            }
                            IouEnvelopeStoreError::Conflict(message) => {
                                chio_kernel::ReceiptStoreError::Conflict(message)
                            }
                            IouEnvelopeStoreError::Backend(message) => {
                                chio_kernel::ReceiptStoreError::Canonical(message)
                            }
                        })
                    })
                    .map_err(|err| match err {
                        chio_kernel::ReceiptStoreError::Schema(error) => {
                            IouEnvelopeStoreError::Schema(error)
                        }
                        chio_kernel::ReceiptStoreError::Conflict(message) => {
                            IouEnvelopeStoreError::Conflict(message)
                        }
                        chio_kernel::ReceiptStoreError::Canonical(message) => {
                            IouEnvelopeStoreError::Backend(message)
                        }
                        other => IouEnvelopeStoreError::Backend(other.to_string()),
                    })
            }
            None => {
                let connection = self.connection()?;
                insert_envelope_on_connection(
                    &connection,
                    envelope.body.receipt_id.as_str(),
                    envelope.body.iou_id.as_str(),
                    receipt_ts,
                    envelope.body.tenant_id.as_deref(),
                    amount,
                    envelope.body.currency.as_str(),
                    issuer_key_id.as_str(),
                    canonical_str,
                )
            }
        }
    }

    fn get_by_receipt_id(
        &self,
        receipt_id: &str,
    ) -> Result<Option<IouEnvelope>, IouEnvelopeStoreError> {
        let connection = self.connection()?;
        let row = connection
            .query_row(
                "SELECT canonical_json, tenant_id, iou_id, amount_units, currency, receipt_timestamp, issuer_key_id FROM iou_envelope WHERE receipt_id = ?1",
                params![receipt_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?, row.get::<_, i64>(3)?, row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?, row.get::<_, String>(6)?)),
            )
            .optional()
            .map_err(|err| IouEnvelopeStoreError::Backend(err.to_string()))?;
        match row {
            Some((canonical, tenant, iou_id, amount, currency, timestamp, issuer)) => {
                let envelope = decode_envelope(&canonical, self.subject_keys.as_ref())?;
                if envelope.body.receipt_id != receipt_id
                    || envelope.body.tenant_id != tenant
                    || envelope.body.iou_id != iou_id
                    || i64::try_from(envelope.body.amount_units).ok() != Some(amount)
                    || envelope.body.currency != currency
                    || i64::try_from(envelope.body.receipt_timestamp).ok() != Some(timestamp)
                    || envelope.signer.to_hex() != issuer
                {
                    return Err(IouEnvelopeStoreError::Integrity("row binding"));
                }
                Ok(Some(envelope))
            }
            None => Ok(None),
        }
    }
}

fn receipt_error_to_iou(error: chio_kernel::ReceiptStoreError) -> IouEnvelopeStoreError {
    match error {
        chio_kernel::ReceiptStoreError::Schema(error) => IouEnvelopeStoreError::Schema(error),
        other => IouEnvelopeStoreError::Backend(other.to_string()),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use chio_core::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
    use chio_core::receipt::{
        body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
        economics::FinancialReceiptMetadata, economics::SettlementStatus, kinds::TrustLevel,
        metadata::GuardEvidence,
    };
    use chio_credit::{CreditEvaluatorHook, LocalCreditAccount};
    use tempfile::tempdir;

    fn make_priced_receipt(kp: &Keypair, receipt_id: &str, cost: u64) -> ChioReceipt {
        let financial = FinancialReceiptMetadata {
            grant_index: 0,
            cost_charged: cost,
            currency: "USD".to_string(),
            budget_remaining: Some(1000 - cost),
            budget_total: Some(1000),
            delegation_depth: 1,
            root_budget_holder: "tenant-a".to_string(),
            payment_reference: None,
            settlement_status: SettlementStatus::Pending,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: None,
        };
        let body = ChioReceiptBody {
            id: receipt_id.to_string(),
            timestamp: 1_710_000_000,
            capability_id: "cap-001".to_string(),
            tool_server: "srv".to_string(),
            tool_name: "tool".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({})).unwrap(),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: sha256_hex(b"{}"),
            policy_hash: "policy".to_string(),
            evidence: vec![GuardEvidence {
                guard_name: "G".to_string(),
                verdict: true,
                details: None,
            }],
            metadata: Some(serde_json::json!({"financial": financial})),
            trust_level: TrustLevel::default(),
            tenant_id: Some("tenant-a".to_string()),
            signer: kp.public_key().id(),
            subject: None,
        };
        ChioReceipt::sign(
            body,
            &RoleSigner::new(AuthorityRole::Receipt, Arc::new(kp.clone())),
        )
        .unwrap()
    }

    const ISSUER_A: [u8; 32] = [71; 32];
    const ISSUER_B: [u8; 32] = [72; 32];

    /// The Subject keys every test store enrolls.
    fn subject_keys() -> Arc<DisjointRoleKeys> {
        Arc::new(
            DisjointRoleKeys::from_pins([
                (
                    AuthorityRole::Subject,
                    Keypair::from_seed(&ISSUER_A).public_key(),
                ),
                (
                    AuthorityRole::Subject,
                    Keypair::from_seed(&ISSUER_B).public_key(),
                ),
            ])
            .unwrap(),
        )
    }

    /// An IOU account with its own Subject issuer that trusts `kernel`
    /// receipts. The issuer and the kernel are always distinct keys.
    fn account(issuer: Keypair, kernel: &Keypair) -> LocalCreditAccount {
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, kernel.public_key()),
            (AuthorityRole::Subject, issuer.public_key()),
        ])
        .unwrap();
        LocalCreditAccount::new(
            Arc::new(RoleSigner::new(AuthorityRole::Subject, Arc::new(issuer))),
            Arc::new(keys),
        )
    }

    fn open_store() -> (tempfile::TempDir, SqliteIouEnvelopeStore) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("iou.sqlite");
        drop(crate::evidence_export::tests::open_evidence_store(&path));
        let manager = SqliteConnectionManager::file(path);
        let pool = crate::pool::sqlite_pool_builder()
            .max_size(2)
            .build(manager)
            .unwrap();
        (
            dir,
            SqliteIouEnvelopeStore::open_with_pool(pool, subject_keys()).unwrap(),
        )
    }

    #[test]
    fn insert_then_get_round_trip() {
        let kp = Keypair::generate();
        let account = account(Keypair::from_seed(&ISSUER_A), &kp);
        let receipt = make_priced_receipt(&kp, "rcpt-store-1", 250);
        let envelope = account.evaluate(&receipt).unwrap().unwrap();
        let (_dir, store) = open_store();
        assert!(store.insert(&envelope).unwrap());
        let fetched = store
            .get_by_receipt_id(&receipt.id)
            .unwrap()
            .expect("envelope was inserted");
        assert_eq!(fetched, envelope);
    }

    #[test]
    fn signed_iou_readback_rejects_signature_and_tenant_projection_tampering() {
        let kp = Keypair::from_seed(&[61; 32]);
        let account = account(Keypair::from_seed(&ISSUER_A), &kp);
        let receipt = make_priced_receipt(&kp, "exact-iou", 250);
        let envelope = account.evaluate(&receipt).unwrap().unwrap();
        let directory = tempdir().unwrap();
        let path = directory.path().join("signed-iou.sqlite");
        drop(crate::evidence_export::tests::open_evidence_store(&path));
        let open = || {
            let pool = crate::pool::sqlite_pool_builder()
                .max_size(2)
                .build(SqliteConnectionManager::file(&path))
                .unwrap();
            SqliteIouEnvelopeStore::open_with_pool(pool, subject_keys()).unwrap()
        };
        let store = open();
        store.insert(&envelope).unwrap();
        assert_eq!(
            store.get_by_receipt_id(&receipt.id).unwrap(),
            Some(envelope.clone())
        );
        drop(store);
        let store = open();
        assert_eq!(
            store.get_by_receipt_id(&receipt.id).unwrap(),
            Some(envelope.clone())
        );
        let connection = store.connection().unwrap();
        connection
            .execute(
                "UPDATE iou_envelope SET tenant_id = 'tenant-b' WHERE receipt_id = ?1",
                [&receipt.id],
            )
            .unwrap();
        assert!(matches!(
            store.get_by_receipt_id(&receipt.id),
            Err(IouEnvelopeStoreError::Integrity("row binding"))
        ));
        connection
            .execute(
                "UPDATE iou_envelope SET tenant_id = 'tenant-a' WHERE receipt_id = ?1",
                [&receipt.id],
            )
            .unwrap();
        let mut tampered = envelope.clone();
        tampered.body.amount_units += 1;
        assert!(matches!(
            store.insert(&tampered),
            Err(IouEnvelopeStoreError::Integrity("signature"))
        ));
        let json = String::from_utf8(canonical_json_bytes(&tampered).unwrap()).unwrap();
        connection
            .execute(
                "UPDATE iou_envelope SET canonical_json = ?1 WHERE receipt_id = ?2",
                params![json, receipt.id],
            )
            .unwrap();
        assert!(matches!(
            store.get_by_receipt_id(&receipt.id),
            Err(IouEnvelopeStoreError::Integrity("signature"))
        ));
    }

    #[test]
    fn duplicate_insert_is_idempotent() {
        let kp = Keypair::generate();
        let account = account(Keypair::from_seed(&ISSUER_A), &kp);
        let receipt = make_priced_receipt(&kp, "rcpt-store-2", 100);
        let envelope = account.evaluate(&receipt).unwrap().unwrap();
        let (_dir, store) = open_store();
        assert!(store.insert(&envelope).unwrap());
        assert!(!store.insert(&envelope).unwrap());
    }

    #[test]
    fn conflicting_envelope_for_same_receipt_id_errors() {
        let kp_a = Keypair::generate();
        let kp_b = Keypair::from_seed(&ISSUER_B);
        let receipt_a = make_priced_receipt(&kp_a, "rcpt-store-3", 100);
        let env_a = account(Keypair::from_seed(&ISSUER_A), &kp_a)
            .evaluate(&receipt_a)
            .unwrap()
            .unwrap();
        let env_b = account(kp_b, &kp_a).evaluate(&receipt_a).unwrap().unwrap();
        assert_eq!(env_a.body.receipt_id, env_b.body.receipt_id);
        assert_ne!(env_a.signer, env_b.signer);
        let (_dir, store) = open_store();
        assert!(store.insert(&env_a).unwrap());
        match store.insert(&env_b) {
            Err(IouEnvelopeStoreError::Conflict(_)) => {}
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn get_missing_returns_none() {
        let (_dir, store) = open_store();
        assert!(store.get_by_receipt_id("nope").unwrap().is_none());
    }

    #[test]
    fn open_alongside_routes_writes_through_the_receipt_writer() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("iou-alongside.sqlite3");
        let receipt_store = crate::evidence_export::tests::open_evidence_store(&path);
        let store = SqliteIouEnvelopeStore::open_alongside(&receipt_store, subject_keys()).unwrap();
        assert!(
            store.writer.is_some(),
            "open_alongside must carry the receipt writer handle"
        );

        let kp = Keypair::generate();
        let account = account(Keypair::from_seed(&ISSUER_A), &kp);
        let receipt = make_priced_receipt(&kp, "rcpt-alongside-1", 42);
        let envelope = account.evaluate(&receipt).unwrap().unwrap();
        assert!(store.insert(&envelope).unwrap());
        assert!(!store.insert(&envelope).unwrap());
        let fetched = store
            .get_by_receipt_id(&receipt.id)
            .unwrap()
            .expect("envelope was inserted");
        assert_eq!(fetched, envelope);
    }

    #[test]
    fn qualified_alongside_store_rejects_iou_rollback() {
        let dir = tempdir().unwrap();
        let anchor_dir = tempfile::Builder::new()
            .prefix("chio-iou-anchor")
            .tempdir_in("/dev/shm")
            .unwrap();
        #[cfg(unix)]
        for root in [dir.path(), anchor_dir.path()] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.path().join("qualified-iou.sqlite3");
        let snapshot = dir.path().join("before-iou.sqlite3");
        let receipt_store = crate::evidence_export::tests::with_evidence_keys(
            crate::SqliteReceiptStore::open_for_finding_pool(
                &path,
                anchor_dir.path(),
                crate::evidence_export::tests::evidence_store_trust(),
            )
            .unwrap(),
        );
        let store = SqliteIouEnvelopeStore::open_alongside(&receipt_store, subject_keys()).unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(connection);
        std::fs::copy(&path, &snapshot).unwrap();

        let kp = Keypair::generate();
        let account = account(Keypair::from_seed(&ISSUER_A), &kp);
        let receipt = make_priced_receipt(&kp, "qualified-iou", 42);
        let envelope = account.evaluate(&receipt).unwrap().unwrap();
        assert!(store.insert(&envelope).unwrap());
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(connection);
        std::fs::copy(&snapshot, &path).unwrap();

        let error = store
            .get_by_receipt_id(&receipt.id)
            .expect_err("IOU rollback must fail a qualified read");
        assert!(
            matches!(error, IouEnvelopeStoreError::Backend(ref message) if message.contains("rollback protection")),
            "unexpected IOU rollback error: {error}"
        );
    }

    #[test]
    fn failed_writer_routed_insert_is_recorded_as_a_writer_failure() {
        // When an IOU store is opened alongside a
        // receipt store, a failed insert routed through the shared writer must
        // surface as a writer FAILURE, not be swallowed as a committed write, so
        // the receipt writer health telemetry stays accurate. The caller still
        // receives the original Conflict variant.
        let dir = tempdir().unwrap();
        let path = dir.path().join("iou-writer-failure.sqlite3");
        let receipt_store = crate::evidence_export::tests::open_evidence_store(&path);
        let store = SqliteIouEnvelopeStore::open_alongside(&receipt_store, subject_keys()).unwrap();
        assert!(store.writer.is_some());

        // Two envelopes share a receipt_id but carry different bytes (different
        // kernel signer), so the second insert conflicts.
        let kp_a = Keypair::generate();
        let kp_b = Keypair::from_seed(&ISSUER_B);
        let receipt = make_priced_receipt(&kp_a, "rcpt-writer-fail-1", 100);
        let env_a = account(Keypair::from_seed(&ISSUER_A), &kp_a)
            .evaluate(&receipt)
            .unwrap()
            .unwrap();
        let env_b = account(kp_b, &kp_a).evaluate(&receipt).unwrap().unwrap();
        assert_eq!(env_a.body.receipt_id, env_b.body.receipt_id);
        assert_ne!(env_a.signer, env_b.signer);

        assert!(store.insert(&env_a).unwrap());

        // `flush_receipt_writes` is a writer barrier, so its snapshot reflects the
        // fully-processed job outcome (no race with `record_write_job_outcome`).
        let failed_before = receipt_store
            .flush_receipt_writes()
            .unwrap()
            .writer
            .failed_total;

        // The conflicting insert must surface as a Conflict to the caller AND be
        // recorded as a writer failure.
        match store.insert(&env_b) {
            Err(IouEnvelopeStoreError::Conflict(_)) => {}
            other => panic!("expected Conflict, got {other:?}"),
        }

        let failed_after = receipt_store
            .flush_receipt_writes()
            .unwrap()
            .writer
            .failed_total;
        assert_eq!(
            failed_after,
            failed_before + 1,
            "a failed IOU insert must increment the receipt writer failed_total"
        );
    }
}
