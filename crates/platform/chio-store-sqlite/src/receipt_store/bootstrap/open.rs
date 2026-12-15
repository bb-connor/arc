// tenant-read-contract: chio_tool_receipts; class=administrative; principal=receipt-integrity
// tenant-read-contract: chio_authorization_receipt_consumptions; class=administrative; principal=kernel-admission
// Contracts: docs/security/trust-boundary-inventory.json
use super::*;

use std::path::PathBuf;

use r2d2_sqlite::SqliteConnectionManager;

const RECEIPT_NAMESPACES: &[&str] = &["receipt"];
const RECEIPT_APPROVAL_NAMESPACES: &[&str] = &["receipt", "approval"];

struct QualifiedReceiptSink {
    durable_sink_id: Option<String>,
    rollback_anchor: Option<Arc<chio_rollback_anchor::RollbackGenerationAnchor>>,
    receipt_sink_qualification: Option<Arc<ReceiptSinkQualification>>,
}

/// Every receipt store connection, the bootstrap connection included, waits
/// this long for a lock another connection or process holds.
const RECEIPT_STORE_BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);

fn configure_sqlite_connection(
    connection: &mut Connection,
    max_page_count: Option<u32>,
) -> Result<(), ReceiptStoreError> {
    connection.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        PRAGMA auto_vacuum = INCREMENTAL;
        "#,
    )?;
    connection.busy_timeout(RECEIPT_STORE_BUSY_TIMEOUT)?;
    assert_sqlite_durability_pragmas(connection)?;
    // Operational growth bound (see `SqlitePoolConfig::max_page_count`): cap the
    // logical page count of the MAIN database file. A write that would push the
    // main file past the cap fails closed with SQLITE_FULL. This bounds the main
    // file only, not the `-wal` sidecar, so it is not a whole-volume exhaustion
    // guard: under checkpoint starvation the WAL can still grow unbounded. `None`
    // leaves SQLite's built-in page ceiling untouched.
    if let Some(max_page_count) = max_page_count {
        connection.pragma_update(None, "max_page_count", max_page_count)?;
        // Verify the cap took effect. SQLite silently ignores a max_page_count of 0
        // (leaving the default multi-gigabyte ceiling) and raises the effective
        // limit to the current database size when the requested cap sits below it,
        // so a caller could otherwise believe a fail-closed growth ceiling is
        // installed while the file is effectively uncapped or already over the
        // ceiling. Read the effective limit back and deny when it is not exactly
        // the requested cap.
        let effective: i64 = connection.query_row("PRAGMA max_page_count", [], |row| row.get(0))?;
        if effective != i64::from(max_page_count) {
            return Err(ReceiptStoreError::Conflict(format!(
                "sqlite max_page_count requested {max_page_count} but effective limit is {effective}"
            )));
        }
    }
    Ok(())
}

fn assert_sqlite_durability_pragmas(connection: &Connection) -> Result<(), ReceiptStoreError> {
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(ReceiptStoreError::Conflict(format!(
            "sqlite receipt store journal_mode must be WAL, got {journal_mode}"
        )));
    }

    let synchronous: i64 = connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    if synchronous != 2 {
        return Err(ReceiptStoreError::Conflict(format!(
            "sqlite receipt store synchronous must be FULL, got {synchronous}"
        )));
    }

    let busy_timeout: i64 = connection.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
    if busy_timeout < 5000 {
        return Err(ReceiptStoreError::Conflict(format!(
            "sqlite receipt store busy_timeout must be at least 5000ms, got {busy_timeout}"
        )));
    }

    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(ReceiptStoreError::Conflict(format!(
            "sqlite receipt store foreign_keys must be ON, got {foreign_keys}"
        )));
    }

    Ok(())
}

fn settlement_store_binding_if_ready(
    connection: &Connection,
) -> Result<Option<chio_settle::SettlementStoreBinding>, ReceiptStoreError> {
    if !settlement_projection_schema_is_installed(connection)? {
        return Ok(None);
    }
    let mut digest = [0u8; 32];
    OsRng.try_fill_bytes(&mut digest).map_err(|error| {
        ReceiptStoreError::Io(std::io::Error::other(format!(
            "failed to generate settlement store binding: {error}"
        )))
    })?;
    Ok(Some(chio_settle::SettlementStoreBinding::from_digest(
        digest,
    )))
}

fn ensure_receipt_sink_identity(connection: &Connection) -> Result<String, ReceiptStoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS chio_receipt_sink_identity (\
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1), \
             sink_id TEXT NOT NULL UNIQUE\
         ) STRICT;",
    )?;
    connection.execute(
        "INSERT OR IGNORE INTO chio_receipt_sink_identity (singleton, sink_id) VALUES (1, ?1)",
        [uuid::Uuid::now_v7().to_string()],
    )?;
    load_receipt_sink_identity(connection)
}

fn load_receipt_sink_identity(connection: &Connection) -> Result<String, ReceiptStoreError> {
    let sink_id = connection
        .query_row(
            "SELECT sink_id FROM chio_receipt_sink_identity WHERE singleton = 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!(
                "receipt database has no durable sink identity: {error}"
            ))
        })?;
    let parsed = uuid::Uuid::parse_str(&sink_id).map_err(|_| {
        ReceiptStoreError::Conflict("receipt database sink identity is invalid".to_owned())
    })?;
    if parsed.to_string() != sink_id {
        return Err(ReceiptStoreError::Conflict(
            "receipt database sink identity is not canonical".to_owned(),
        ));
    }
    Ok(sink_id)
}

fn receipt_sink_filesystem_path(path: &Path) -> Result<PathBuf, ReceiptStoreError> {
    let Some(path_text) = path.to_str() else {
        return Ok(path.to_path_buf());
    };
    if crate::is_in_memory_sqlite_path(path_text) {
        return Err(ReceiptStoreError::Conflict(
            "finding-pool receipt sink requires a durable SQLite path".to_string(),
        ));
    }
    let path_without_fragment = path_text
        .split_once('#')
        .map_or(path_text, |(database, _)| database);
    let filesystem_path = crate::sqlite_filesystem_path(path_without_fragment);
    let filesystem_path = if path_text.starts_with("file:") {
        PathBuf::from(crate::percent_decode_sqlite_uri(
            filesystem_path.to_string_lossy().as_ref(),
        ))
    } else {
        filesystem_path
    };
    Ok(filesystem_path)
}

fn qualify_receipt_sink(
    path: &Path,
    connection: &Connection,
    internal_sink_id: &str,
    rollback_anchor_root: Option<&Path>,
) -> Result<QualifiedReceiptSink, ReceiptStoreError> {
    let Some(rollback_anchor_root) = rollback_anchor_root else {
        return Ok(QualifiedReceiptSink {
            durable_sink_id: None,
            rollback_anchor: None,
            receipt_sink_qualification: None,
        });
    };
    let filesystem_path = receipt_sink_filesystem_path(path)?;
    chio_rollback_anchor::require_separate_snapshot_domain(&filesystem_path, rollback_anchor_root)
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("receipt rollback protection failed: {error}"))
        })?;
    let qualification = Arc::new(ReceiptSinkQualification::capture(
        &filesystem_path,
        internal_sink_id,
    )?);
    let file_sink_binding = qualification.durable_file_binding();
    load_receipt_rollback_generation(connection)?;
    let mut scope = Vec::new();
    append_receipt_sink_binding_part(&mut scope, b"chio.receipt-store.rollback-generation.v1");
    append_receipt_sink_binding_part(&mut scope, file_sink_binding.as_bytes());
    let anchor = chio_rollback_anchor::RollbackGenerationAnchor::open(rollback_anchor_root, &scope)
        .map(Arc::new)
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("receipt rollback protection failed: {error}"))
        })?;
    anchor
        .bind_initial_while(|| {
            let generation =
                load_receipt_rollback_generation(connection).map_err(|error| error.to_string())?;
            let has_receipts =
                receipt_store_has_receipts(connection).map_err(|error| error.to_string())?;
            Ok((generation, !has_receipts))
        })
        .map_err(|error| {
            ReceiptStoreError::Conflict(format!("receipt rollback protection failed: {error}"))
        })?;
    let anchor_instance_id = anchor.instance_id().map_err(|error| {
        ReceiptStoreError::Conflict(format!("receipt rollback protection failed: {error}"))
    })?;
    let durable_sink_id = anchored_receipt_sink_binding(&file_sink_binding, &anchor_instance_id);
    Ok(QualifiedReceiptSink {
        durable_sink_id: Some(durable_sink_id),
        rollback_anchor: Some(anchor),
        receipt_sink_qualification: Some(qualification),
    })
}

fn anchored_receipt_sink_binding(file_sink_binding: &str, anchor_instance_id: &str) -> String {
    let mut material = Vec::new();
    append_receipt_sink_binding_part(
        &mut material,
        b"chio.receipt-store.anchored-durable-sink-binding.v1",
    );
    append_receipt_sink_binding_part(&mut material, file_sink_binding.as_bytes());
    append_receipt_sink_binding_part(&mut material, anchor_instance_id.as_bytes());
    sha256_hex(&material)
}

fn append_receipt_sink_binding_part(material: &mut Vec<u8>, part: &[u8]) {
    material.extend_from_slice(&crate::integer::count(part.len()).to_be_bytes());
    material.extend_from_slice(part);
}

fn settlement_projection_schema_is_installed(
    connection: &Connection,
) -> Result<bool, ReceiptStoreError> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(crate::dead_letters::SETTLE_DEAD_LETTERS_SCHEMA)?;
    reference.execute_batch(crate::settle_attempts::SETTLE_ATTEMPTS_SCHEMA)?;
    Ok(settlement_schema_manifest(connection)? == settlement_schema_manifest(&reference)?)
}

#[derive(Debug, PartialEq, Eq)]
struct SettlementSchemaObject {
    object_type: String,
    name: String,
    table_name: String,
    sql: String,
}

fn settlement_schema_manifest(
    connection: &Connection,
) -> Result<Vec<SettlementSchemaObject>, ReceiptStoreError> {
    let mut statement = connection.prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_master \
         WHERE name IN (\
             'settle_attempts', \
             'idx_settle_attempts_visible', \
             'settle_dead_letters', \
             'idx_settle_dead_letters_finalized_at', \
             'trg_settle_attempts_reject_terminal_insert', \
             'trg_settle_dead_letters_reject_attempt_insert'\
         ) OR (\
             type = 'trigger' AND \
             tbl_name IN ('settle_attempts', 'settle_dead_letters')\
         ) ORDER BY type ASC, name ASC",
    )?;
    let manifest = statement
        .query_map([], |row| {
            Ok(SettlementSchemaObject {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ReceiptStoreError::from)?;
    Ok(manifest)
}

impl SqliteReceiptStore {
    pub fn open(
        path: impl AsRef<Path>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_clock(
            path,
            Arc::new(chio_security_types::clock::SystemClock),
            receipt_trust,
        )
    }

    pub fn open_with_clock(
        path: impl AsRef<Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_options_and_clock(
            path,
            crate::SqliteStoreOptions::default(),
            clock,
            receipt_trust,
        )
    }

    pub fn open_existing_with_clock(
        path: impl AsRef<Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_existing_with_options_and_clock(
            path,
            crate::SqliteStoreOptions::default(),
            clock,
            receipt_trust,
        )
    }

    /// Wait until the commit actor has seeded its durable head before a host
    /// advertises readiness. The flush barrier is processed only after actor
    /// initialization, and the serving check preserves a poisoned-head failure.
    pub fn wait_for_writer_ready(&self, timeout: Duration) -> Result<(), ReceiptStoreError> {
        self.receipt_commit_actor.flush_with_timeout(timeout)?;
        if !self.writer_serving_closed() {
            return Ok(());
        }
        Err(self.writer_startup_failure())
    }

    /// Wait up to `wait` for the writer's seed. `Ok(true)`: the seed verified
    /// the history and the writer is serving. `Ok(false)`: the single writer is
    /// still verifying a large history and serves queued commands in order once
    /// it finishes. A poisoned seed or a failed writer thread is an error.
    pub fn wait_for_writer_seed(&self, wait: Duration) -> Result<bool, ReceiptStoreError> {
        let settled = self.receipt_commit_actor.health.wait_seed_settled(wait);
        let thread_failed = self
            .receipt_commit_actor
            .worker
            .health()
            .is_none_or(chio_supervisor::HealthFlag::is_serving_closed);
        if thread_failed || (settled && self.writer_serving_closed()) {
            return Err(self.writer_startup_failure());
        }
        Ok(settled)
    }

    /// The authority clock this store's history is written against.
    pub fn authority_clock(&self) -> Arc<dyn chio_security_types::clock::Clock> {
        Arc::new(self.clock.clone())
    }

    /// Join this store's writer on a dedicated reaper thread when the store is
    /// released, never on the releasing thread. A shared service store can be
    /// released last by an async task, which must not block on that join.
    pub fn join_writer_on_reaper(&self) {
        if let Some(writer) = self.receipt_commit_actor.worker.join.as_ref() {
            writer.join_on_reaper.store(true, Ordering::SeqCst);
        }
    }

    pub fn writer_joins_on_reaper(&self) -> bool {
        self.receipt_commit_actor
            .worker
            .join
            .as_ref()
            .is_some_and(|writer| writer.join_on_reaper.load(Ordering::SeqCst))
    }

    fn writer_startup_failure(&self) -> ReceiptStoreError {
        let detail = self
            .receipt_commit_actor
            .writer_counters()
            .last_error
            .unwrap_or_else(|| "durable receipt head is unavailable".to_string());
        ReceiptStoreError::Conflict(format!(
            "receipt commit writer failed startup readiness: {detail}"
        ))
    }

    pub fn open_existing(
        path: impl AsRef<Path>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_existing_with_pool_config(
            path,
            crate::SqlitePoolConfig::default(),
            receipt_trust,
        )
    }

    pub fn open_with_pool_config(
        path: impl AsRef<Path>,
        pool_config: crate::SqlitePoolConfig,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_options(
            path,
            crate::SqliteStoreOptions {
                pool: pool_config,
                ..crate::SqliteStoreOptions::default()
            },
            receipt_trust,
        )
    }

    fn open_existing_with_pool_config(
        path: impl AsRef<Path>,
        pool_config: crate::SqlitePoolConfig,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_existing_with_options(
            path,
            crate::SqliteStoreOptions {
                pool: pool_config,
                ..crate::SqliteStoreOptions::default()
            },
            receipt_trust,
        )
    }

    pub fn open_with_options(
        path: impl AsRef<Path>,
        options: crate::SqliteStoreOptions,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_options_and_clock(
            path,
            options,
            Arc::new(chio_security_types::clock::SystemClock),
            receipt_trust,
        )
    }

    pub fn open_with_options_and_clock(
        path: impl AsRef<Path>,
        options: crate::SqliteStoreOptions,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_pool_config_and_flags(path, options, true, None, clock, receipt_trust)
    }

    pub fn open_existing_with_options(
        path: impl AsRef<Path>,
        options: crate::SqliteStoreOptions,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_existing_with_options_and_clock(
            path,
            options,
            Arc::new(chio_security_types::clock::SystemClock),
            receipt_trust,
        )
    }

    pub fn open_existing_with_options_and_clock(
        path: impl AsRef<Path>,
        options: crate::SqliteStoreOptions,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_pool_config_and_flags(path, options, false, None, clock, receipt_trust)
    }

    /// Open a receipt store that may be bound to a qualified finding-pool
    /// ledger. The anchor root must live on a different filesystem device from
    /// the SQLite database and must be private to the effective user.
    pub fn open_for_finding_pool(
        path: impl AsRef<Path>,
        rollback_anchor_root: impl AsRef<Path>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_for_finding_pool_with_clock(
            path,
            rollback_anchor_root,
            Arc::new(chio_security_types::clock::SystemClock),
            receipt_trust,
        )
    }

    pub fn open_for_finding_pool_with_clock(
        path: impl AsRef<Path>,
        rollback_anchor_root: impl AsRef<Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_pool_config_and_flags(
            path,
            crate::SqliteStoreOptions::default(),
            true,
            Some(rollback_anchor_root.as_ref()),
            clock,
            receipt_trust,
        )
    }

    /// Reopen an existing receipt store with its protected finding-pool sink
    /// generation. An existing populated store cannot be adopted if its
    /// external anchor is absent.
    pub fn open_existing_for_finding_pool(
        path: impl AsRef<Path>,
        rollback_anchor_root: impl AsRef<Path>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_existing_for_finding_pool_with_clock(
            path,
            rollback_anchor_root,
            Arc::new(chio_security_types::clock::SystemClock),
            receipt_trust,
        )
    }

    pub fn open_existing_for_finding_pool_with_clock(
        path: impl AsRef<Path>,
        rollback_anchor_root: impl AsRef<Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_pool_config_and_flags(
            path,
            crate::SqliteStoreOptions::default(),
            false,
            Some(rollback_anchor_root.as_ref()),
            clock,
            receipt_trust,
        )
    }

    fn open_with_pool_config_and_flags(
        path: impl AsRef<Path>,
        options: crate::SqliteStoreOptions,
        create_if_missing: bool,
        rollback_anchor_root: Option<&Path>,
        clock: Arc<dyn chio_security_types::clock::Clock>,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        let ReceiptStoreTrust {
            receipts: receipt_trust,
            checkpoints,
        } = receipt_trust.into();
        // The writer's first seed verifies checkpoints under these keys.
        let checkpoint_signer_keys = CheckpointKeySlot::new(checkpoints);
        // Fail before any path access, catalog work or writer startup.
        let enrollment = receipt_trust.snapshot()?;
        let clock = crate::store_clock::StoreClock::new(clock);
        let path = path.as_ref();
        if rollback_anchor_root.is_some() {
            let Some(path_text) = path.to_str() else {
                return Err(ReceiptStoreError::Conflict(
                    "finding-pool receipt sink requires a durable SQLite path".to_string(),
                ));
            };
            if crate::is_in_memory_sqlite_path(path_text) {
                return Err(ReceiptStoreError::Conflict(
                    "finding-pool receipt sink requires a durable SQLite path".to_string(),
                ));
            }
            if crate::sqlite_uri_disables_locking(path_text) {
                return Err(ReceiptStoreError::Conflict(
                    "finding-pool receipt sink SQLite URI disables file locking".to_string(),
                ));
            }
            if crate::sqlite_uri_is_read_only(path_text) {
                return Err(ReceiptStoreError::Conflict(
                    "finding-pool receipt sink SQLite URI is read-only".to_string(),
                ));
            }
            if crate::sqlite_uri_has_nonlocal_authority(path_text) {
                return Err(ReceiptStoreError::Conflict(
                    "finding-pool receipt sink SQLite URI has a non-local authority".to_string(),
                ));
            }
        }
        let connection_flags = if create_if_missing {
            None
        } else {
            Some(existing_database_open_flags())
        };

        if create_if_missing {
            // Resolve `file:` URIs to their on-disk path before deriving the
            // parent: a raw `parent()` on `file:/dir/db?mode=rwc` folds the
            // scheme and query into a bogus directory and skips the real one.
            if let Some(parent) = crate::sqlite_parent_dir_to_create(path) {
                fs::create_dir_all(&parent)?;
            }
        }

        let mut connection = match connection_flags {
            Some(flags) => Connection::open_with_flags(path, flags).map_err(|error| {
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen) {
                    ReceiptStoreError::NotFound(format!(
                        "receipt database {} does not exist",
                        path.display()
                    ))
                } else {
                    ReceiptStoreError::Sqlite(error)
                }
            })?,
            None => Connection::open(path)?,
        };
        connection.busy_timeout(RECEIPT_STORE_BUSY_TIMEOUT)?;
        if !create_if_missing {
            require_existing_receipt_schema(path, &connection)?;
            let snapshot =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
            let (namespaces, state) = receipt_namespaces(&snapshot)?;
            if state != crate::SchemaState::Current {
                return Err(ReceiptStoreError::Schema(
                    chio_security_types::schema::SchemaRefusal::CreationNotAllowed,
                ));
            }
            super::super::openings::validate_receipt_store_identity(&snapshot)?;
            validate_receipt_catalog(&snapshot, namespaces.len() == 2)?;
            crate::capability_lineage::reject_unsigned_projection_lineage(&snapshot, "main")?;
            verify_receipt_cost_projection(&snapshot)?;
            let internal_sink_id = load_receipt_sink_identity(&snapshot)?;
            load_receipt_rollback_generation(&snapshot)?;
            snapshot.commit()?;
            configure_sqlite_connection(&mut connection, options.pool.max_page_count)?;
            let QualifiedReceiptSink {
                durable_sink_id,
                rollback_anchor,
                receipt_sink_qualification,
            } = qualify_receipt_sink(path, &connection, &internal_sink_id, rollback_anchor_root)?;
            let settlement_store_binding = settlement_store_binding_if_ready(&connection)?;
            drop(connection);

            let reader_pool = build_receipt_pool(
                path,
                options.pool.reader_pool_max_size,
                "reader",
                connection_flags,
                options.pool.max_page_count,
                receipt_sink_qualification.clone(),
            )?;
            let writer_pool = build_receipt_pool(
                path,
                options.pool.writer_pool_max_size,
                "writer",
                connection_flags,
                options.pool.max_page_count,
                receipt_sink_qualification.clone(),
            )?;

            receipt_trust.require_current(&enrollment)?;
            return Ok(Self {
                receipt_trust: receipt_trust.clone(),
                clock: clock.clone(),
                receipt_commit_actor: ReceiptCommitActor::start(
                    writer_pool,
                    clock.clone(),
                    options.incremental_verification,
                    rollback_anchor.clone(),
                    receipt_sink_qualification.clone(),
                    receipt_trust.clone(),
                    checkpoint_signer_keys.clone(),
                ),
                rollback_anchor,
                pool: reader_pool,
                settlement_store_binding,
                durable_sink_id,
                receipt_sink_qualification,
                incremental_verification: options.incremental_verification,
                export_signer_keys: None,
                checkpoint_signer_keys,
            });
        }

        let (namespaces, _) = receipt_namespaces(&connection)?;
        let schema =
            begin_receipt_creation(&mut connection, namespaces, options.pool.max_page_count)?;
        if schema.is_fresh() {
            create_receipt_schema(schema.connection())?;
            super::super::openings::seed_receipt_store_identity(
                schema.connection(),
                &chio_kernel::rng::OsEntropyRng,
            )?;
            schema
                .stamp(RECEIPT_STORE_SCHEMA_KEY)
                .map_err(ReceiptStoreError::from)?;
        }
        super::super::openings::validate_receipt_store_identity(schema.connection())?;
        validate_receipt_catalog(schema.connection(), namespaces.len() == 2)?;
        super::support::validate_claim_receipt_log_entries_in_transaction(schema.connection())?;
        // Checkpoint signatures verify only under the `Checkpoint` keys pinned
        // at open. The writer seed and every checkpoint read re-verify the
        // chain and its projections under those keys, and refuse when none
        // are pinned.
        crate::capability_lineage::reject_unsigned_projection_lineage(schema.connection(), "main")?;
        verify_receipt_cost_projection(schema.connection())?;
        let internal_sink_id = load_receipt_sink_identity(schema.connection())?;
        load_receipt_rollback_generation(schema.connection())?;
        schema.commit().map_err(ReceiptStoreError::from)?;
        configure_sqlite_connection(&mut connection, options.pool.max_page_count)?;

        let QualifiedReceiptSink {
            durable_sink_id,
            rollback_anchor,
            receipt_sink_qualification,
        } = qualify_receipt_sink(path, &connection, &internal_sink_id, rollback_anchor_root)?;

        let settlement_store_binding = settlement_store_binding_if_ready(&connection)?;

        drop(connection);

        let reader_pool = build_receipt_pool(
            path,
            options.pool.reader_pool_max_size,
            "reader",
            connection_flags,
            options.pool.max_page_count,
            receipt_sink_qualification.clone(),
        )?;
        let writer_pool = build_receipt_pool(
            path,
            options.pool.writer_pool_max_size,
            "writer",
            connection_flags,
            options.pool.max_page_count,
            receipt_sink_qualification.clone(),
        )?;

        receipt_trust.require_current(&enrollment)?;
        Ok(Self {
            receipt_trust: receipt_trust.clone(),
            clock: clock.clone(),
            receipt_commit_actor: ReceiptCommitActor::start(
                writer_pool,
                clock.clone(),
                options.incremental_verification,
                rollback_anchor.clone(),
                receipt_sink_qualification.clone(),
                receipt_trust.clone(),
                checkpoint_signer_keys.clone(),
            ),
            rollback_anchor,
            pool: reader_pool,
            settlement_store_binding,
            durable_sink_id,
            receipt_sink_qualification,
            incremental_verification: options.incremental_verification,
            export_signer_keys: None,
            checkpoint_signer_keys,
        })
    }

    pub fn open_with_pool_sizes(
        path: impl AsRef<Path>,
        reader_pool_max_size: u32,
        writer_pool_max_size: u32,
        receipt_trust: impl Into<ReceiptStoreTrust>,
    ) -> Result<Self, ReceiptStoreError> {
        Self::open_with_pool_config(
            path,
            crate::SqlitePoolConfig {
                reader_pool_max_size,
                writer_pool_max_size,
                max_page_count: None,
            },
            receipt_trust,
        )
    }
}

fn build_receipt_pool(
    path: &Path,
    max_size: u32,
    pool_name: &str,
    flags: Option<rusqlite::OpenFlags>,
    max_page_count: Option<u32>,
    receipt_sink_qualification: Option<Arc<ReceiptSinkQualification>>,
) -> Result<Pool<SqliteConnectionManager>, ReceiptStoreError> {
    if max_size == 0 {
        return Err(ReceiptStoreError::Pool(format!(
            "{pool_name} receipt sqlite pool max_size must be greater than zero"
        )));
    }
    let mut manager = SqliteConnectionManager::file(path);
    if let Some(flags) = flags {
        manager = manager.with_flags(flags);
    }
    let manager = manager.with_init(move |connection| {
        configure_sqlite_connection(connection, max_page_count).map_err(|error| match error {
            ReceiptStoreError::Sqlite(error) => error,
            other => rusqlite::Error::InvalidParameterName(other.to_string()),
        })?;
        if let Some(qualification) = receipt_sink_qualification.as_deref() {
            qualification
                .validate_connection(connection)
                .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
        }
        Ok(())
    });
    crate::pool::sqlite_pool_builder()
        .max_size(max_size)
        .build(manager)
        .map_err(|error| ReceiptStoreError::Pool(error.to_string()))
}

fn existing_database_open_flags() -> rusqlite::OpenFlags {
    rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
}

fn require_existing_receipt_schema(
    path: &Path,
    connection: &Connection,
) -> Result<(), ReceiptStoreError> {
    const REQUIRED_TABLES: &[&str] = &[
        "chio_tool_receipts",
        "chio_child_receipts",
        "claim_receipt_log_entries",
        "kernel_checkpoints",
        "checkpoint_tree_heads",
        "checkpoint_predecessor_witnesses",
        "checkpoint_publication_metadata",
    ];

    for table in REQUIRED_TABLES {
        let exists: Option<String> = connection
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [*table],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(ReceiptStoreError::NotFound(format!(
                "receipt database {} is not an initialized Chio receipt store: missing table {table}",
                path.display()
            )));
        }
    }

    Ok(())
}

fn receipt_namespaces(
    connection: &Connection,
) -> Result<(&'static [&'static str], crate::SchemaState), ReceiptStoreError> {
    match crate::schema_version::inspect_schema(connection, RECEIPT_NAMESPACES) {
        Ok(state) => Ok((RECEIPT_NAMESPACES, state)),
        Err(crate::SchemaVersionError::UnexpectedNamespaces) => {
            let state =
                crate::schema_version::inspect_schema(connection, RECEIPT_APPROVAL_NAMESPACES)
                    .map_err(ReceiptStoreError::from)?;
            Ok((RECEIPT_APPROVAL_NAMESPACES, state))
        }
        Err(error) => Err(error.into()),
    }
}

fn begin_receipt_creation<'a>(
    connection: &'a mut Connection,
    namespaces: &[&str],
    max_page_count: Option<u32>,
) -> Result<crate::schema_version::SchemaTransaction<'a>, ReceiptStoreError> {
    if crate::schema_version::inspect_schema(connection, namespaces)
        .map_err(ReceiptStoreError::from)?
        == crate::SchemaState::Empty
    {
        let lock =
            connection.transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)?;
        let fresh = crate::schema_version::inspect_schema(&lock, namespaces)
            .map_err(ReceiptStoreError::from)?
            == crate::SchemaState::Empty;
        // Only the creator keeps the lock until its bootstrap connection
        // closes. The mode starts once the lock is held: a connection waiting
        // in exclusive mode keeps its shared lock and deadlocks the creator.
        if fresh {
            lock.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        }
        lock.commit()?;
        if fresh {
            connection.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
            let mode: i64 = connection.pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
            if mode != 2 {
                return Err(ReceiptStoreError::Conflict(
                    "receipt creation requires incremental auto-vacuum".into(),
                ));
            }
        }
    }
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if crate::schema_version::inspect_schema(&transaction, namespaces)
        .map_err(ReceiptStoreError::from)?
        == crate::SchemaState::Empty
    {
        if let Some(limit) = max_page_count {
            transaction.pragma_update(None, "max_page_count", limit)?;
            let effective: i64 =
                transaction.query_row("PRAGMA max_page_count", [], |row| row.get(0))?;
            if effective != i64::from(limit) {
                return Err(ReceiptStoreError::Conflict(format!(
                    "sqlite max_page_count requested {limit} but effective limit is {effective}"
                )));
            }
        }
    }
    crate::schema_version::SchemaTransaction::from_transaction(transaction, namespaces)
        .map_err(ReceiptStoreError::from)
}

pub(crate) fn validate_receipt_database(
    connection: &mut Connection,
) -> Result<(), ReceiptStoreError> {
    let transaction = connection.transaction()?;
    let (namespaces, state) = receipt_namespaces(&transaction)?;
    if state == crate::SchemaState::Empty {
        return Err(crate::SchemaVersionError::CreationNotAllowed.into());
    }
    validate_receipt_catalog(&transaction, namespaces == RECEIPT_APPROVAL_NAMESPACES)?;
    transaction.commit()?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn initialize_test_receipt_database(
    connection: &mut Connection,
) -> Result<(), ReceiptStoreError> {
    let schema = crate::schema_version::SchemaTransaction::begin(connection, RECEIPT_NAMESPACES)
        .map_err(ReceiptStoreError::from)?;
    if schema.is_fresh() {
        create_receipt_schema(schema.connection())?;
        super::super::openings::seed_receipt_store_identity(
            schema.connection(),
            &chio_kernel::rng::OsEntropyRng,
        )?;
        schema.stamp("receipt").map_err(ReceiptStoreError::from)?;
    }
    super::super::openings::validate_receipt_store_identity(schema.connection())?;
    validate_receipt_catalog(schema.connection(), false)?;
    schema.commit().map_err(ReceiptStoreError::from)
}

pub(crate) fn validate_receipt_catalog(
    connection: &Connection,
    colocated: bool,
) -> Result<(), ReceiptStoreError> {
    let mut reference = Connection::open_in_memory()?;
    let namespaces = if colocated {
        RECEIPT_APPROVAL_NAMESPACES
    } else {
        RECEIPT_NAMESPACES
    };
    let schema = crate::schema_version::SchemaTransaction::begin(&mut reference, namespaces)
        .map_err(ReceiptStoreError::from)?;
    create_receipt_schema(schema.connection())?;
    if colocated {
        schema
            .connection()
            .execute_batch(crate::approval_store::APPROVAL_SCHEMA)?;
    }
    crate::schema_catalog::validate_against(connection, schema.connection())
        .map_err(ReceiptStoreError::from)
}

pub fn initialize_receipt_approval_database(
    path: impl AsRef<Path>,
) -> Result<(), ReceiptStoreError> {
    let path = path.as_ref();
    if let Some(parent) = crate::sqlite_parent_dir_to_create(path) {
        fs::create_dir_all(parent)?;
    }
    let mut connection = Connection::open(path)?;
    let schema = begin_receipt_creation(&mut connection, RECEIPT_APPROVAL_NAMESPACES, None)?;
    if schema.is_fresh() {
        create_receipt_schema(schema.connection())?;
        super::super::openings::seed_receipt_store_identity(
            schema.connection(),
            &chio_kernel::rng::OsEntropyRng,
        )?;
        schema
            .connection()
            .execute_batch(crate::approval_store::APPROVAL_SCHEMA)?;
        for namespace in RECEIPT_APPROVAL_NAMESPACES {
            schema.stamp(namespace).map_err(ReceiptStoreError::from)?;
        }
    }
    super::super::openings::validate_receipt_store_identity(schema.connection())?;
    validate_receipt_catalog(schema.connection(), true)?;
    load_receipt_sink_identity(schema.connection())?;
    load_receipt_rollback_generation(schema.connection())?;
    schema.commit().map_err(ReceiptStoreError::from)?;
    configure_sqlite_connection(&mut connection, None)
}

fn create_receipt_schema(transaction: &rusqlite::Transaction<'_>) -> Result<(), ReceiptStoreError> {
    transaction.execute_batch(super::super::openings::RECEIPT_OPENINGS_SCHEMA)?;
    transaction.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS chio_tool_receipts (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                receipt_id TEXT NOT NULL UNIQUE,
                kernel_key_id TEXT NOT NULL CHECK (
                    typeof(kernel_key_id) = 'text' AND
                    length(kernel_key_id) = 64 AND octet_length(kernel_key_id) = 64 * octet_length('0') AND
                    instr(kernel_key_id, char(0)) = 0 AND
                    kernel_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                timestamp INTEGER NOT NULL,
                capability_id TEXT NOT NULL,
                subject_key TEXT,
                issuer_key TEXT,
                grant_index INTEGER,
                tool_server TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision_kind TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                tenant_id TEXT,
                cost_currency TEXT CHECK (
                    cost_currency IS NULL OR (
                        typeof(cost_currency) = 'text' AND
                        length(cost_currency) = 3 AND instr(cost_currency, char(0)) = 0 AND octet_length(cost_currency) <= 12 AND
                        cost_currency NOT GLOB '*[^A-Z]*'
                    )
                ),
                cost_charged_be BLOB CHECK (
                    (cost_currency IS NULL AND cost_charged_be IS NULL) OR
                    (
                        cost_currency IS NOT NULL AND
                        typeof(cost_charged_be) = 'blob' AND
                        length(cost_charged_be) = 8
                    )
                ),
                attempted_cost_be BLOB CHECK (
                    attempted_cost_be IS NULL OR (
                        typeof(attempted_cost_be) = 'blob' AND length(attempted_cost_be) = 8
                    )
                )
            );

            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_kernel_key
                ON chio_tool_receipts(kernel_key_id, timestamp);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_timestamp
                ON chio_tool_receipts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_capability
                ON chio_tool_receipts(capability_id);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_subject
                ON chio_tool_receipts(subject_key);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_grant
                ON chio_tool_receipts(capability_id, grant_index);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_tool
                ON chio_tool_receipts(tool_server, tool_name);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_decision
                ON chio_tool_receipts(decision_kind);
            CREATE INDEX IF NOT EXISTS idx_chio_tool_receipts_tenant
                ON chio_tool_receipts(tenant_id);

            CREATE TABLE IF NOT EXISTS chio_security_evidence_index (
                evidence_id TEXT NOT NULL PRIMARY KEY,
                receipt_id TEXT NOT NULL UNIQUE
            );

            CREATE TRIGGER IF NOT EXISTS chio_security_evidence_index_reject_update
            BEFORE UPDATE ON chio_security_evidence_index
            BEGIN
                SELECT RAISE(ABORT, 'security evidence index entries are immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS chio_security_evidence_index_reject_delete
            BEFORE DELETE ON chio_security_evidence_index
            BEGIN
                SELECT RAISE(ABORT, 'security evidence index entries are immutable');
            END;

            CREATE TABLE IF NOT EXISTS chio_authorization_receipt_consumptions (
                authorization_receipt_id TEXT PRIMARY KEY REFERENCES chio_tool_receipts(receipt_id) ON DELETE RESTRICT,
                consumer_receipt_id TEXT NOT NULL UNIQUE,
                request_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_call_id TEXT NOT NULL,
                -- tenant_id may be NULL for non-enterprise / single-tenant
                -- deployments where the authorization receipt itself carries
                -- `tenant_id: None`. The consumption record mirrors the
                -- receipt's tenant scope verbatim.
                tenant_id TEXT,
                parameter_hash TEXT NOT NULL,
                consumed_at_unix_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_chio_authorization_consumptions_consumer
                ON chio_authorization_receipt_consumptions(consumer_receipt_id);
            CREATE INDEX IF NOT EXISTS idx_chio_authorization_consumptions_scope
                ON chio_authorization_receipt_consumptions(session_id, tool_call_id, request_id);

            CREATE TABLE IF NOT EXISTS settlement_reconciliations (
                receipt_id TEXT PRIMARY KEY REFERENCES chio_tool_receipts(receipt_id) ON DELETE CASCADE,
                reconciliation_state TEXT NOT NULL,
                note TEXT,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_settlement_reconciliations_updated_at
                ON settlement_reconciliations(updated_at);

            CREATE TABLE IF NOT EXISTS metered_billing_reconciliations (
                receipt_id TEXT PRIMARY KEY REFERENCES chio_tool_receipts(receipt_id) ON DELETE CASCADE,
                adapter_kind TEXT NOT NULL,
                evidence_id TEXT NOT NULL,
                observed_units INTEGER NOT NULL,
                billed_cost_units INTEGER NOT NULL,
                billed_cost_currency TEXT NOT NULL,
                evidence_sha256 TEXT,
                recorded_at INTEGER NOT NULL,
                reconciliation_state TEXT NOT NULL,
                note TEXT,
                updated_at INTEGER NOT NULL,
                UNIQUE (adapter_kind, evidence_id)
            );
            CREATE INDEX IF NOT EXISTS idx_metered_billing_reconciliations_updated_at
                ON metered_billing_reconciliations(updated_at);

            CREATE TABLE IF NOT EXISTS underwriting_decisions (
                decision_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                capability_id TEXT,
                subject_key TEXT,
                tool_server TEXT,
                tool_name TEXT,
                outcome TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                review_state TEXT NOT NULL,
                risk_class TEXT NOT NULL,
                supersedes_decision_id TEXT REFERENCES underwriting_decisions(decision_id),
                superseded_by_decision_id TEXT REFERENCES underwriting_decisions(decision_id),
                premium_units INTEGER,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_issued_at
                ON underwriting_decisions(issued_at);
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_capability
                ON underwriting_decisions(capability_id);
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_subject
                ON underwriting_decisions(subject_key);
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_tool
                ON underwriting_decisions(tool_server, tool_name);
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_outcome
                ON underwriting_decisions(outcome);
            CREATE INDEX IF NOT EXISTS idx_underwriting_decisions_lifecycle
                ON underwriting_decisions(lifecycle_state);

            CREATE TABLE IF NOT EXISTS underwriting_appeals (
                appeal_id TEXT PRIMARY KEY,
                decision_id TEXT NOT NULL REFERENCES underwriting_decisions(decision_id) ON DELETE CASCADE,
                requested_by TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                note TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                resolved_by TEXT,
                replacement_decision_id TEXT REFERENCES underwriting_decisions(decision_id)
            );
            CREATE INDEX IF NOT EXISTS idx_underwriting_appeals_decision
                ON underwriting_appeals(decision_id);
            CREATE INDEX IF NOT EXISTS idx_underwriting_appeals_status
                ON underwriting_appeals(status);
            CREATE INDEX IF NOT EXISTS idx_underwriting_appeals_updated_at
                ON underwriting_appeals(updated_at);

            CREATE TABLE IF NOT EXISTS credit_facilities (
                facility_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                capability_id TEXT,
                subject_key TEXT,
                tool_server TEXT,
                tool_name TEXT,
                disposition TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                supersedes_facility_id TEXT REFERENCES credit_facilities(facility_id),
                superseded_by_facility_id TEXT REFERENCES credit_facilities(facility_id),
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_issued_at
                ON credit_facilities(issued_at);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_expires_at
                ON credit_facilities(expires_at);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_capability
                ON credit_facilities(capability_id);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_subject
                ON credit_facilities(subject_key);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_tool
                ON credit_facilities(tool_server, tool_name);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_disposition
                ON credit_facilities(disposition);
            CREATE INDEX IF NOT EXISTS idx_credit_facilities_lifecycle
                ON credit_facilities(lifecycle_state);

            CREATE TABLE IF NOT EXISTS credit_bonds (
                bond_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                facility_id TEXT,
                capability_id TEXT,
                subject_key TEXT,
                tool_server TEXT,
                tool_name TEXT,
                disposition TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                supersedes_bond_id TEXT REFERENCES credit_bonds(bond_id),
                superseded_by_bond_id TEXT REFERENCES credit_bonds(bond_id),
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_issued_at
                ON credit_bonds(issued_at);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_expires_at
                ON credit_bonds(expires_at);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_facility
                ON credit_bonds(facility_id);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_capability
                ON credit_bonds(capability_id);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_subject
                ON credit_bonds(subject_key);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_tool
                ON credit_bonds(tool_server, tool_name);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_disposition
                ON credit_bonds(disposition);
            CREATE INDEX IF NOT EXISTS idx_credit_bonds_lifecycle
                ON credit_bonds(lifecycle_state);

            CREATE TABLE IF NOT EXISTS liability_providers (
                provider_record_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                provider_id TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                supersedes_provider_record_id TEXT REFERENCES liability_providers(provider_record_id),
                superseded_by_provider_record_id TEXT REFERENCES liability_providers(provider_record_id),
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_providers_issued_at
                ON liability_providers(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_providers_provider_id
                ON liability_providers(provider_id);
            CREATE INDEX IF NOT EXISTS idx_liability_providers_lifecycle
                ON liability_providers(lifecycle_state);

            CREATE TABLE IF NOT EXISTS liability_quote_requests (
                quote_request_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                provider_id TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                coverage_class TEXT NOT NULL,
                currency TEXT NOT NULL,
                subject_key TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_quote_requests_issued_at
                ON liability_quote_requests(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_quote_requests_provider
                ON liability_quote_requests(provider_id);
            CREATE INDEX IF NOT EXISTS idx_liability_quote_requests_subject
                ON liability_quote_requests(subject_key);

            CREATE TABLE IF NOT EXISTS liability_quote_responses (
                quote_response_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                quote_request_id TEXT NOT NULL REFERENCES liability_quote_requests(quote_request_id),
                provider_id TEXT NOT NULL,
                disposition TEXT NOT NULL,
                expires_at INTEGER,
                supersedes_quote_response_id TEXT REFERENCES liability_quote_responses(quote_response_id),
                superseded_by_quote_response_id TEXT REFERENCES liability_quote_responses(quote_response_id),
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_quote_responses_issued_at
                ON liability_quote_responses(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_quote_responses_request
                ON liability_quote_responses(quote_request_id);
            CREATE INDEX IF NOT EXISTS idx_liability_quote_responses_provider
                ON liability_quote_responses(provider_id);

            CREATE TABLE IF NOT EXISTS liability_pricing_authorities (
                authority_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                quote_request_id TEXT NOT NULL REFERENCES liability_quote_requests(quote_request_id),
                provider_id TEXT NOT NULL,
                facility_id TEXT NOT NULL,
                underwriting_decision_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_pricing_authorities_request
                ON liability_pricing_authorities(quote_request_id);
            CREATE INDEX IF NOT EXISTS idx_liability_pricing_authorities_provider
                ON liability_pricing_authorities(provider_id);
            CREATE INDEX IF NOT EXISTS idx_liability_pricing_authorities_facility
                ON liability_pricing_authorities(facility_id);

            CREATE TABLE IF NOT EXISTS liability_placements (
                placement_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                quote_request_id TEXT NOT NULL REFERENCES liability_quote_requests(quote_request_id),
                quote_response_id TEXT NOT NULL REFERENCES liability_quote_responses(quote_response_id),
                provider_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_placements_request
                ON liability_placements(quote_request_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_placements_response
                ON liability_placements(quote_response_id);
            CREATE INDEX IF NOT EXISTS idx_liability_placements_provider
                ON liability_placements(provider_id);

            CREATE TABLE IF NOT EXISTS liability_bound_coverages (
                bound_coverage_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                quote_request_id TEXT NOT NULL REFERENCES liability_quote_requests(quote_request_id),
                quote_response_id TEXT NOT NULL REFERENCES liability_quote_responses(quote_response_id),
                placement_id TEXT NOT NULL REFERENCES liability_placements(placement_id),
                provider_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_bound_coverages_request
                ON liability_bound_coverages(quote_request_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_bound_coverages_response
                ON liability_bound_coverages(quote_response_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_bound_coverages_placement
                ON liability_bound_coverages(placement_id);
            CREATE INDEX IF NOT EXISTS idx_liability_bound_coverages_provider
                ON liability_bound_coverages(provider_id);

            CREATE TABLE IF NOT EXISTS liability_auto_bind_decisions (
                decision_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                quote_request_id TEXT NOT NULL REFERENCES liability_quote_requests(quote_request_id),
                quote_response_id TEXT NOT NULL REFERENCES liability_quote_responses(quote_response_id),
                authority_id TEXT NOT NULL REFERENCES liability_pricing_authorities(authority_id),
                provider_id TEXT NOT NULL,
                disposition TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_liability_auto_bind_decisions_response
                ON liability_auto_bind_decisions(quote_response_id);
            CREATE INDEX IF NOT EXISTS idx_liability_auto_bind_decisions_request
                ON liability_auto_bind_decisions(quote_request_id);
            CREATE INDEX IF NOT EXISTS idx_liability_auto_bind_decisions_authority
                ON liability_auto_bind_decisions(authority_id);

            CREATE TABLE IF NOT EXISTS liability_claim_packages (
                claim_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                provider_id TEXT NOT NULL,
                policy_number TEXT NOT NULL,
                jurisdiction TEXT NOT NULL,
                subject_key TEXT NOT NULL,
                claim_event_at INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_packages_issued_at
                ON liability_claim_packages(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_claim_packages_provider
                ON liability_claim_packages(provider_id);
            CREATE INDEX IF NOT EXISTS idx_liability_claim_packages_policy_number
                ON liability_claim_packages(policy_number);
            CREATE INDEX IF NOT EXISTS idx_liability_claim_packages_subject
                ON liability_claim_packages(subject_key);

            CREATE TABLE IF NOT EXISTS liability_claim_responses (
                claim_response_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                provider_id TEXT NOT NULL,
                disposition TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_responses_issued_at
                ON liability_claim_responses(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_claim_responses_provider
                ON liability_claim_responses(provider_id);

            CREATE TABLE IF NOT EXISTS liability_claim_disputes (
                dispute_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                claim_response_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_responses(claim_response_id),
                provider_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_disputes_issued_at
                ON liability_claim_disputes(issued_at);
            CREATE INDEX IF NOT EXISTS idx_liability_claim_disputes_provider
                ON liability_claim_disputes(provider_id);

            CREATE TABLE IF NOT EXISTS liability_claim_adjudications (
                adjudication_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                dispute_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_disputes(dispute_id),
                outcome TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_adjudications_issued_at
                ON liability_claim_adjudications(issued_at);

            CREATE TABLE IF NOT EXISTS liability_claim_payout_instructions (
                payout_instruction_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                adjudication_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_adjudications(adjudication_id),
                payout_amount_units INTEGER NOT NULL,
                payout_amount_currency TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_payout_instructions_issued_at
                ON liability_claim_payout_instructions(issued_at);

            CREATE TABLE IF NOT EXISTS liability_claim_payout_receipts (
                payout_receipt_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                payout_instruction_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_payout_instructions(payout_instruction_id),
                reconciliation_state TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_payout_receipts_issued_at
                ON liability_claim_payout_receipts(issued_at);

            CREATE TABLE IF NOT EXISTS liability_claim_settlement_instructions (
                settlement_instruction_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                payout_receipt_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_payout_receipts(payout_receipt_id),
                settlement_kind TEXT NOT NULL,
                payer_role TEXT NOT NULL,
                payer_id TEXT NOT NULL,
                payee_role TEXT NOT NULL,
                payee_id TEXT NOT NULL,
                settlement_amount_units INTEGER NOT NULL,
                settlement_amount_currency TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_settlement_instructions_issued_at
                ON liability_claim_settlement_instructions(issued_at);

            CREATE TABLE IF NOT EXISTS liability_claim_settlement_receipts (
                settlement_receipt_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                claim_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_packages(claim_id),
                settlement_instruction_id TEXT NOT NULL UNIQUE REFERENCES liability_claim_settlement_instructions(settlement_instruction_id),
                reconciliation_state TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_liability_claim_settlement_receipts_issued_at
                ON liability_claim_settlement_receipts(issued_at);

            CREATE TABLE IF NOT EXISTS credit_loss_lifecycle (
                event_id TEXT PRIMARY KEY,
                issued_at INTEGER NOT NULL,
                bond_id TEXT NOT NULL REFERENCES credit_bonds(bond_id),
                facility_id TEXT,
                capability_id TEXT,
                subject_key TEXT,
                tool_server TEXT,
                tool_name TEXT,
                event_kind TEXT NOT NULL,
                projected_bond_lifecycle_state TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                signer_key_id TEXT NOT NULL CHECK (
                    typeof(signer_key_id) = 'text' AND length(signer_key_id) = 64
                    AND instr(signer_key_id, char(0)) = 0 AND octet_length(signer_key_id) = 64
                    AND signer_key_id NOT GLOB '*[^0-9a-f]*'
                ),
                signature TEXT NOT NULL CHECK (
                    typeof(signature) = 'text' AND length(signature) = 6175
                    AND instr(signature, char(0)) = 0 AND octet_length(signature) = 6175
                    AND substr(signature, 1, 5) = 'sig1.'
                    AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                )
            );
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_issued_at
                ON credit_loss_lifecycle(issued_at);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_bond
                ON credit_loss_lifecycle(bond_id);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_facility
                ON credit_loss_lifecycle(facility_id);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_capability
                ON credit_loss_lifecycle(capability_id);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_subject
                ON credit_loss_lifecycle(subject_key);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_tool
                ON credit_loss_lifecycle(tool_server, tool_name);
            CREATE INDEX IF NOT EXISTS idx_credit_loss_lifecycle_kind
                ON credit_loss_lifecycle(event_kind);

            CREATE TABLE IF NOT EXISTS chio_child_receipts (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                receipt_id TEXT NOT NULL UNIQUE,
                timestamp INTEGER NOT NULL,
                session_id TEXT NOT NULL,
                parent_request_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                operation_kind TEXT NOT NULL,
                terminal_state TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                outcome_hash TEXT NOT NULL,
                raw_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_chio_child_receipts_timestamp
                ON chio_child_receipts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_chio_child_receipts_session
                ON chio_child_receipts(session_id);
            CREATE INDEX IF NOT EXISTS idx_chio_child_receipts_parent
                ON chio_child_receipts(parent_request_id);
            CREATE INDEX IF NOT EXISTS idx_chio_child_receipts_request
                ON chio_child_receipts(request_id);

            CREATE TABLE IF NOT EXISTS claim_receipt_log_entries (
                entry_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                receipt_id TEXT NOT NULL UNIQUE,
                receipt_kind TEXT NOT NULL,
                source_seq INTEGER NOT NULL,
                timestamp INTEGER NOT NULL,
                capability_id TEXT,
                session_id TEXT,
                parent_request_id TEXT,
                request_id TEXT,
                subject_key TEXT,
                issuer_key TEXT,
                tool_server TEXT,
                tool_name TEXT,
                raw_json TEXT NOT NULL,
                CHECK (entry_seq > 0),
                CHECK (source_seq > 0),
                CHECK (receipt_kind IN ('tool_receipt', 'child_receipt')),
                CHECK (
                    (receipt_kind = 'tool_receipt'
                        AND capability_id IS NOT NULL
                        AND session_id IS NULL
                        AND parent_request_id IS NULL
                        AND request_id IS NULL
                        AND tool_server IS NOT NULL
                        AND tool_name IS NOT NULL)
                    OR
                    (receipt_kind = 'child_receipt'
                        AND capability_id IS NULL
                        AND session_id IS NOT NULL
                        AND parent_request_id IS NOT NULL
                        AND request_id IS NOT NULL
                        AND tool_server IS NULL
                        AND tool_name IS NULL)
                )
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_claim_receipt_log_kind_source
                ON claim_receipt_log_entries(receipt_kind, source_seq);
            CREATE INDEX IF NOT EXISTS idx_claim_receipt_log_timestamp
                ON claim_receipt_log_entries(timestamp, entry_seq);
            CREATE INDEX IF NOT EXISTS idx_claim_receipt_log_tool
                ON claim_receipt_log_entries(tool_server, tool_name, timestamp)
                WHERE receipt_kind = 'tool_receipt';
            CREATE INDEX IF NOT EXISTS idx_claim_receipt_log_child_request
                ON claim_receipt_log_entries(session_id, request_id, timestamp)
                WHERE receipt_kind = 'child_receipt';

            DROP TRIGGER IF EXISTS chio_tool_receipts_project_claim_log_entry;
            CREATE TRIGGER chio_tool_receipts_project_claim_log_entry
            AFTER INSERT ON chio_tool_receipts
            BEGIN
                INSERT INTO claim_receipt_log_entries (
                    receipt_id,
                    receipt_kind,
                    source_seq,
                    timestamp,
                    capability_id,
                    session_id,
                    parent_request_id,
                    request_id,
                    subject_key,
                    issuer_key,
                    tool_server,
                    tool_name,
                    raw_json
                ) VALUES (
                    NEW.receipt_id,
                    'tool_receipt',
                    NEW.seq,
                    NEW.timestamp,
                    NEW.capability_id,
                    NULL,
                    NULL,
                    NULL,
                    NEW.subject_key,
                    NEW.issuer_key,
                    NEW.tool_server,
                    NEW.tool_name,
                    NEW.raw_json
                );
            END;

            DROP TRIGGER IF EXISTS chio_child_receipts_project_claim_log_entry;
            CREATE TRIGGER chio_child_receipts_project_claim_log_entry
            AFTER INSERT ON chio_child_receipts
            BEGIN
                INSERT INTO claim_receipt_log_entries (
                    receipt_id,
                    receipt_kind,
                    source_seq,
                    timestamp,
                    capability_id,
                    session_id,
                    parent_request_id,
                    request_id,
                    subject_key,
                    issuer_key,
                    tool_server,
                    tool_name,
                    raw_json
                ) VALUES (
                    NEW.receipt_id,
                    'child_receipt',
                    NEW.seq,
                    NEW.timestamp,
                    NULL,
                    NEW.session_id,
                    NEW.parent_request_id,
                    NEW.request_id,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NEW.raw_json
                );
            END;

            CREATE TABLE IF NOT EXISTS session_anchors (
                anchor_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                auth_context_fingerprint TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                supersedes_anchor_id TEXT REFERENCES session_anchors(anchor_id),
                is_current INTEGER NOT NULL DEFAULT 1,
                source_kind TEXT NOT NULL,
                json_sha256 TEXT NOT NULL,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_session_anchors_session
                ON session_anchors(session_id, issued_at DESC);
            CREATE INDEX IF NOT EXISTS idx_session_anchors_supersedes
                ON session_anchors(supersedes_anchor_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_session_anchors_current
                ON session_anchors(session_id)
                WHERE is_current = 1;

            CREATE TABLE IF NOT EXISTS request_lineage (
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                parent_request_id TEXT,
                session_anchor_id TEXT REFERENCES session_anchors(anchor_id),
                recorded_at INTEGER NOT NULL,
                request_fingerprint TEXT,
                source_kind TEXT NOT NULL,
                json_sha256 TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (session_id, request_id)
            );
            CREATE INDEX IF NOT EXISTS idx_request_lineage_parent
                ON request_lineage(session_id, parent_request_id);
            CREATE INDEX IF NOT EXISTS idx_request_lineage_anchor
                ON request_lineage(session_anchor_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_request_lineage_fingerprint
                ON request_lineage(session_id, COALESCE(session_anchor_id, ''), request_fingerprint)
                WHERE request_fingerprint IS NOT NULL;

            CREATE TABLE IF NOT EXISTS receipt_lineage_statements (
                receipt_id TEXT PRIMARY KEY,
                statement_id TEXT,
                request_id TEXT,
                session_id TEXT,
                session_anchor_id TEXT REFERENCES session_anchors(anchor_id),
                chain_id TEXT,
                parent_request_id TEXT,
                parent_receipt_id TEXT,
                evidence_class TEXT,
                evidence_sources_json TEXT,
                verified_session_anchor INTEGER NOT NULL DEFAULT 0,
                verified_parent_request INTEGER NOT NULL DEFAULT 0,
                verified_parent_receipt INTEGER NOT NULL DEFAULT 0,
                replay_protected INTEGER NOT NULL DEFAULT 0,
                recorded_at INTEGER NOT NULL,
                source_kind TEXT NOT NULL,
                json_sha256 TEXT NOT NULL,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_receipt_lineage_request
                ON receipt_lineage_statements(session_id, request_id);
            CREATE INDEX IF NOT EXISTS idx_receipt_lineage_parent_request
                ON receipt_lineage_statements(session_id, parent_request_id);
            CREATE INDEX IF NOT EXISTS idx_receipt_lineage_parent_receipt
                ON receipt_lineage_statements(parent_receipt_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_receipt_lineage_statement_id
                ON receipt_lineage_statements(statement_id)
                WHERE statement_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_receipt_lineage_anchor
                ON receipt_lineage_statements(session_anchor_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_receipt_lineage_request_anchor
                ON receipt_lineage_statements(session_id, COALESCE(session_anchor_id, ''), request_id)
                WHERE session_id IS NOT NULL
                  AND request_id IS NOT NULL;

            "#,
        )?;
    super::support::ensure_checkpoint_schema(transaction)?;
    transaction.execute_batch(r#"
            CREATE TABLE IF NOT EXISTS capability_lineage (
                capability_id        TEXT PRIMARY KEY,
                subject_key          TEXT NOT NULL,
                issuer_key           TEXT NOT NULL,
                issued_at            INTEGER NOT NULL,
                expires_at           INTEGER NOT NULL,
                grants_json          TEXT NOT NULL,
                delegation_depth     INTEGER NOT NULL DEFAULT 0,
                parent_capability_id TEXT REFERENCES capability_lineage(capability_id),
                federated_parent_capability_id TEXT,
                provenance TEXT NOT NULL
                    CHECK (provenance IN ('signed_token', 'synthetic_anchor')),
                signed_capability_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_capability_lineage_subject
                ON capability_lineage(subject_key);
            CREATE INDEX IF NOT EXISTS idx_capability_lineage_issuer
                ON capability_lineage(issuer_key);
            CREATE INDEX IF NOT EXISTS idx_capability_lineage_issued_at
                ON capability_lineage(issued_at);
            CREATE INDEX IF NOT EXISTS idx_capability_lineage_parent
                ON capability_lineage(parent_capability_id);
            CREATE INDEX IF NOT EXISTS idx_capability_lineage_federated_parent
                ON capability_lineage(federated_parent_capability_id);
            CREATE TABLE IF NOT EXISTS federated_lineage_bridges (
                local_capability_id TEXT PRIMARY KEY REFERENCES capability_lineage(capability_id) ON DELETE CASCADE,
                parent_capability_id TEXT NOT NULL,
                share_id TEXT REFERENCES federated_evidence_shares(share_id)
            );
            CREATE INDEX IF NOT EXISTS idx_federated_lineage_bridges_parent
                ON federated_lineage_bridges(parent_capability_id);

            CREATE TABLE IF NOT EXISTS federated_evidence_shares (
                share_id TEXT PRIMARY KEY,
                manifest_hash TEXT NOT NULL,
                imported_at INTEGER NOT NULL,
                exported_at INTEGER NOT NULL,
                issuer TEXT NOT NULL,
                partner TEXT NOT NULL,
                signer_public_key TEXT NOT NULL,
                require_proofs INTEGER NOT NULL DEFAULT 0,
                query_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_federated_evidence_shares_imported_at
                ON federated_evidence_shares(imported_at);

            CREATE TABLE IF NOT EXISTS federated_share_tool_receipts (
                share_id TEXT NOT NULL REFERENCES federated_evidence_shares(share_id) ON DELETE CASCADE,
                seq INTEGER NOT NULL,
                receipt_id TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                capability_id TEXT NOT NULL,
                subject_key TEXT,
                issuer_key TEXT,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (share_id, seq),
                UNIQUE (share_id, receipt_id)
            );
            CREATE INDEX IF NOT EXISTS idx_federated_share_receipts_capability
                ON federated_share_tool_receipts(capability_id);
            CREATE INDEX IF NOT EXISTS idx_federated_share_receipts_subject
                ON federated_share_tool_receipts(subject_key);

            CREATE TABLE IF NOT EXISTS federated_share_capability_lineage (
                share_id TEXT NOT NULL REFERENCES federated_evidence_shares(share_id) ON DELETE CASCADE,
                capability_id TEXT NOT NULL,
                subject_key TEXT NOT NULL,
                issuer_key TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                grants_json TEXT NOT NULL,
                delegation_depth INTEGER NOT NULL DEFAULT 0,
                parent_capability_id TEXT,
                federated_parent_capability_id TEXT,
                provenance TEXT NOT NULL
                    CHECK (provenance IN ('signed_token', 'synthetic_anchor')),
                signed_capability_json TEXT,
                PRIMARY KEY (share_id, capability_id)
            );
            CREATE INDEX IF NOT EXISTS idx_federated_share_lineage_capability
                ON federated_share_capability_lineage(capability_id);
            CREATE INDEX IF NOT EXISTS idx_federated_share_lineage_subject
                ON federated_share_capability_lineage(subject_key);

            CREATE TABLE IF NOT EXISTS receipt_retention_watermark (
                archived_through_entry_seq INTEGER NOT NULL,
                archived_through_timestamp INTEGER NOT NULL,
                archive_path               TEXT NOT NULL,
                archive_sha256             TEXT,
                rotated_at                 INTEGER NOT NULL,
                CHECK (archived_through_entry_seq >= 0)
            );

            "#,
        )?;
    transaction.execute_batch(crate::iou_store::IOU_ENVELOPE_SCHEMA)?;
    transaction.execute_batch(crate::dead_letters::SETTLE_DEAD_LETTERS_SCHEMA)?;
    transaction.execute_batch(crate::settle_attempts::SETTLE_ATTEMPTS_SCHEMA)?;
    super::support::install_receipt_cost_indexes(transaction)?;
    super::support::validate_indexed_security_evidence_schema(transaction)?;
    super::support::ensure_receipt_retention_watermark_table(transaction)?;
    super::support::ensure_receipt_retention_tombstones(transaction)?;
    super::support::drop_transparency_projection_guards(transaction)?;
    super::support::validate_claim_receipt_log_entries_in_transaction(transaction)?;
    super::support::validate_checkpoint_transparency_projections(
        transaction,
        &super::support::CheckpointKeys::unconfigured(),
    )?;
    super::support::ensure_transparency_projection_guards(transaction)?;
    verify_receipt_cost_projection(transaction)?;
    initialize_receipt_rollback_generation(transaction)?;
    ensure_receipt_sink_identity(transaction)?;
    Ok(())
}
