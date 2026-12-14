//! Parameterized receipt filters shared by live and retained snapshots.
use crate::receipt_store::support::{decode_indexed_chio_receipt, sqlite_positive_u64};
use crate::receipt_store::SqliteReceiptStore;
use chio_kernel::receipt_query::{ReceiptQuery, ReceiptQueryResult, MAX_QUERY_LIMIT};
use chio_kernel::receipt_store::TrustedKernelKeys;
use chio_kernel::{ReceiptStoreError, StoredToolReceipt};
use rusqlite::{params, Connection};

/// Subject filter over the attribution a row's own store recorded.
const RECORDED_ATTRIBUTION: &str = "(?9 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?9)";

/// Subject filter over archived rows that recorded no attribution, of the
/// capabilities whose current lineage carries the subject, bound as a JSON
/// array in ?15. Disjoint from [`RECORDED_ATTRIBUTION`].
const UNRECORDED_ATTRIBUTION: &str = "(?9 IS NOT NULL AND r.subject_key IS NULL
    AND cl.capability_id IS NULL
    AND r.capability_id IN (SELECT value FROM json_each(?15)))";

/// Keep both row bindings with the payload through pagination and attribution
/// merging. Membership in the SQL filter alone cannot authorize a receipt.
pub(crate) struct IndexedToolRow {
    pub(crate) seq: u64,
    raw_json: String,
    receipt_id: String,
    kernel_key_id: String,
}

impl IndexedToolRow {
    fn read(row: &rusqlite::Row<'_>) -> Result<Self, ReceiptStoreError> {
        Ok(Self {
            seq: sqlite_positive_u64(row.get(0)?, "receipt seq")?,
            raw_json: row.get(1)?,
            receipt_id: row.get(2)?,
            kernel_key_id: row.get(3)?,
        })
    }

    pub(crate) fn verify(
        self,
        tenant: Option<&str>,
        trusted: &TrustedKernelKeys,
    ) -> Result<StoredToolReceipt, ReceiptStoreError> {
        let receipt = decode_indexed_chio_receipt(
            &self.raw_json,
            "persisted tool receipt",
            Some(self.seq),
            &self.receipt_id,
            &self.kernel_key_id,
            trusted,
        )?;
        if tenant.is_some_and(|tenant| receipt.tenant_id.as_deref() != Some(tenant)) {
            return Err(
                chio_kernel::receipt_query::ReceiptReadError::TenantProjectionMismatch.into(),
            );
        }
        Ok(StoredToolReceipt {
            seq: self.seq,
            receipt,
        })
    }
}

pub(crate) fn receipt_query_sql(
    query: &ReceiptQuery,
    tenant_fragment: &str,
) -> Result<(String, String), ReceiptStoreError> {
    receipt_query_sql_for(query, tenant_fragment, RECORDED_ATTRIBUTION)
}

fn receipt_query_sql_for(
    query: &ReceiptQuery,
    tenant_fragment: &str,
    subject_fragment: &str,
) -> Result<(String, String), ReceiptStoreError> {
    let currency = query
        .validated_cost_currency()
        .map_err(ReceiptStoreError::ReadBoundary)?;
    let cost_fragment = match (
        query.min_cost.is_some(),
        query.max_cost.is_some(),
        currency.is_some(),
    ) {
        (false, false, false) => "AND ?13 IS NULL",
        (false, false, true) => "AND r.cost_currency = ?13",
        (true, false, true) => "AND r.cost_currency = ?13 AND r.cost_charged_be >= ?7",
        (false, true, true) => "AND r.cost_currency = ?13 AND r.cost_charged_be <= ?8",
        (true, true, true) => {
            "AND r.cost_currency = ?13 AND r.cost_charged_be >= ?7 AND r.cost_charged_be <= ?8"
        }
        _ => {
            return Err(ReceiptStoreError::ReadBoundary(
                "receipt query cost bounds require a currency".to_string(),
            ))
        }
    };
    let from_where = format!(
        r#"
        FROM chio_tool_receipts r
        LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
        WHERE (?1 IS NULL OR r.capability_id = ?1)
          AND (?2 IS NULL OR r.tool_server = ?2)
          AND (?3 IS NULL OR r.tool_name = ?3)
          AND (?4 IS NULL OR r.decision_kind = ?4)
          AND (?5 IS NULL OR r.timestamp >= ?5)
          AND (?6 IS NULL OR r.timestamp <= ?6)
          AND r.kernel_key_id IN (SELECT value FROM json_each(?14))
          {cost_fragment}
          AND {subject_fragment}
          AND {tenant_fragment}
    "#
    );
    let data_sql = format!(
        r#"
        SELECT r.seq, r.raw_json, r.receipt_id, r.kernel_key_id
        {from_where}
          AND (?10 IS NULL OR r.seq > ?10)
        ORDER BY r.seq ASC
        LIMIT ?11
    "#
    );
    let count_sql = format!("SELECT COUNT(*) {from_where}");
    Ok((data_sql, count_sql))
}

impl SqliteReceiptStore {
    /// Internal implementation for `query_receipts` (called from `receipt_query` module).
    ///
    /// Requires access to the private `connection` field, so it lives here in `receipt_store`.
    pub(crate) fn query_receipts_impl(
        &self,
        query: &ReceiptQuery,
    ) -> Result<ReceiptQueryResult, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let result = query_receipts_on_connection(&transaction, query, None, &trusted)?;
        transaction.commit()?;
        Ok(result)
    }
}

pub(crate) fn query_receipts_on_connection(
    connection: &Connection,
    query: &ReceiptQuery,
    archived_through: Option<u64>,
    trusted: &TrustedKernelKeys,
) -> Result<ReceiptQueryResult, ReceiptStoreError> {
    // Validate the `outcome` filter against the known decision_kind values.
    // Silently accepting unknown values would return zero results and could
    // mask caller bugs; fail explicitly instead.
    const VALID_OUTCOMES: &[&str] = &["allow", "deny", "cancelled", "incomplete"];
    if let Some(outcome) = query.outcome.as_deref() {
        if !VALID_OUTCOMES.contains(&outcome) {
            return Err(ReceiptStoreError::InvalidOutcome(format!(
                "unknown outcome filter {:?}; valid values are: allow, deny, cancelled, incomplete",
                outcome
            )));
        }
    }

    let limit = query.limit.clamp(1, MAX_QUERY_LIMIT);

    // Tenant reads always exclude rows without that exact signed tenant.
    let read_scope = query
        .effective_read_scope()
        .map_err(ReceiptStoreError::from)?;
    let tenant_fragment = match read_scope.tenant.as_deref() {
        None => "(?12 IS NULL)",
        Some(_) => "(r.tenant_id = ?12)",
    };

    // `archived_through` is an authenticated integer from the live ledger,
    // never a caller-supplied SQL fragment. Copied but uncommitted tails
    // in an archive must not participate in filters, counts or pages.
    let prefix_fragment = archived_through.map(|watermark| format!(
            "{tenant_fragment} AND EXISTS (SELECT 1 FROM claim_receipt_log_entries e WHERE e.receipt_kind = 'tool_receipt' AND e.source_seq = r.seq AND e.receipt_id = r.receipt_id AND e.entry_seq <= {watermark})"
        ));
    let (data_sql, count_sql) =
        receipt_query_sql(query, prefix_fragment.as_deref().unwrap_or(tenant_fragment))?;

    let cap_id = query.capability_id.as_deref();
    let tool_srv = query.tool_server.as_deref();
    let tool_nm = query.tool_name.as_deref();
    let outcome = query.outcome.as_deref();
    let since = query
        .since
        .map(crate::integer::checked::<_, i64>)
        .transpose()?;
    let until = query
        .until
        .map(crate::integer::checked::<_, i64>)
        .transpose()?;
    let min_cost = query.min_cost.map(|value| value.to_be_bytes().to_vec());
    let max_cost = query.max_cost.map(|value| value.to_be_bytes().to_vec());
    let agent_sub = query.agent_subject.as_deref();
    let tenant = read_scope.tenant.as_deref();
    let cost_currency = query.cost_currency.as_deref();
    let trusted_ids = trusted.id_json_array();
    // Convert cursor to signed i64 for SQLite. SQLite AUTOINCREMENT seq
    // values are bounded by i64::MAX; a cursor above that can never be
    // exceeded. Convert with a checked cast: on overflow return an empty
    // receipts page (the cursor excludes everything) while still reporting
    // the correct total_count for the uncursored filter set.
    let cursor_i64: Option<i64> = match query.cursor {
        None => None,
        Some(c) => match i64::try_from(c) {
            Ok(v) => Some(v),
            Err(_) => {
                // cursor > i64::MAX: no AUTOINCREMENT seq can exceed it.
                // Run only the count query (no cursor applied) and return empty.
                // ?10 and ?11 (cursor/limit) are not used in the count query
                // but must still bind placeholders if we reuse `params!`;
                // bind ?10 and ?11 as NULL / 0 to keep ?12 through ?14 stable.
                let total_count: u64 = connection
                    .query_row(
                        &count_sql,
                        params![
                            cap_id,
                            tool_srv,
                            tool_nm,
                            outcome,
                            since,
                            until,
                            min_cost,
                            max_cost,
                            agent_sub,
                            // ?10, ?11 unused in count_sql but bound so ?12
                            // resolves to the tenant filter.
                            None::<i64>,
                            0i64,
                            tenant,
                            cost_currency,
                            trusted_ids,
                        ],
                        |row| row.get::<_, i64>(0),
                    )
                    .map(|n| u64::try_from(n.max(0)).unwrap_or_default())?;
                return Ok(ReceiptQueryResult {
                    receipts: Vec::new(),
                    total_count,
                    next_cursor: None,
                    snapshot: None,
                });
            }
        },
    };

    let receipts = {
        let mut statement = connection.prepare(&data_sql)?;
        let mut rows = statement.query(params![
            cap_id,
            tool_srv,
            tool_nm,
            outcome,
            since,
            until,
            min_cost,
            max_cost,
            agent_sub,
            cursor_i64,
            crate::integer::checked::<_, i64>(limit)?,
            tenant,
            cost_currency,
            trusted_ids,
        ])?;

        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(IndexedToolRow::read(row)?.verify(tenant, trusted)?);
        }
        receipts
    };

    let total_count: u64 = connection
        .query_row(
            &count_sql,
            params![
                cap_id,
                tool_srv,
                tool_nm,
                outcome,
                since,
                until,
                min_cost,
                max_cost,
                agent_sub,
                // ?10, ?11 unused in count_sql; bound to keep ?12 stable.
                None::<i64>,
                0i64,
                tenant,
                cost_currency,
                trusted_ids,
            ],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| u64::try_from(n.max(0)).unwrap_or_default())?;

    // next_cursor is Some(last_seq) when the page is full (more results may exist).
    let next_cursor = if receipts.len() == limit {
        receipts.last().map(|r| r.seq)
    } else {
        None
    };

    Ok(ReceiptQueryResult {
        receipts,
        total_count,
        next_cursor,
        snapshot: None,
    })
}

/// Archived rows `query` selects through the current lineage of their
/// capability: rows that recorded no attribution, of the capabilities in
/// `capabilities`, a JSON array the caller bounds. Returns the rows after the
/// cursor, at most one page of indexed rows in seq order, and the
/// uncursored count. The caller verifies every row it keeps.
pub(crate) fn unrecorded_attribution_rows(
    archive: &Connection,
    query: &ReceiptQuery,
    archived_through: u64,
    capabilities: &str,
    trusted: &TrustedKernelKeys,
) -> Result<(Vec<IndexedToolRow>, u64), ReceiptStoreError> {
    let limit = query.limit.clamp(1, MAX_QUERY_LIMIT);
    let read_scope = query
        .effective_read_scope()
        .map_err(ReceiptStoreError::from)?;
    let tenant_fragment = match read_scope.tenant.as_deref() {
        None => "(?12 IS NULL)",
        Some(_) => "(r.tenant_id = ?12)",
    };
    let prefix_fragment = format!(
        "{tenant_fragment} AND EXISTS (SELECT 1 FROM claim_receipt_log_entries e WHERE e.receipt_kind = 'tool_receipt' AND e.source_seq = r.seq AND e.receipt_id = r.receipt_id AND e.entry_seq <= {archived_through})"
    );
    let (data_sql, count_sql) =
        receipt_query_sql_for(query, &prefix_fragment, UNRECORDED_ATTRIBUTION)?;
    let since = query
        .since
        .map(crate::integer::checked::<_, i64>)
        .transpose()?;
    let until = query
        .until
        .map(crate::integer::checked::<_, i64>)
        .transpose()?;
    let min_cost = query.min_cost.map(|value| value.to_be_bytes().to_vec());
    let max_cost = query.max_cost.map(|value| value.to_be_bytes().to_vec());
    let tenant = read_scope.tenant.as_deref();
    let trusted_ids = trusted.id_json_array();
    let total_count: u64 = archive
        .query_row(
            &count_sql,
            params![
                query.capability_id.as_deref(),
                query.tool_server.as_deref(),
                query.tool_name.as_deref(),
                query.outcome.as_deref(),
                since,
                until,
                min_cost,
                max_cost,
                query.agent_subject.as_deref(),
                // ?10, ?11 unused in count_sql; bound to keep ?12 stable.
                None::<i64>,
                0i64,
                tenant,
                query.cost_currency.as_deref(),
                trusted_ids,
                capabilities,
            ],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| u64::try_from(n.max(0)).unwrap_or_default())?;
    // A cursor beyond every representable seq selects no row.
    let cursor = match query.cursor {
        None => None,
        Some(cursor) => match i64::try_from(cursor) {
            Ok(cursor) => Some(cursor),
            Err(_) => return Ok((Vec::new(), total_count)),
        },
    };
    let mut statement = archive.prepare(&data_sql)?;
    let mut rows = statement.query(params![
        query.capability_id.as_deref(),
        query.tool_server.as_deref(),
        query.tool_name.as_deref(),
        query.outcome.as_deref(),
        since,
        until,
        min_cost,
        max_cost,
        query.agent_subject.as_deref(),
        cursor,
        crate::integer::checked::<_, i64>(limit)?,
        tenant,
        query.cost_currency.as_deref(),
        trusted_ids,
        capabilities,
    ])?;
    let mut selected = Vec::new();
    while let Some(row) = rows.next()? {
        selected.push(IndexedToolRow::read(row)?);
    }
    Ok((selected, total_count))
}
