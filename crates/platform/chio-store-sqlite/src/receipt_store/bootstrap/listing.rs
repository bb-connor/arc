use super::*;
use chio_kernel::receipt_store::{ReceiptTrustError, TrustedKernelKeys};

fn receipt_text<'a>(
    row: &'a rusqlite::Row<'_>,
    column: &str,
) -> Result<&'a str, ReceiptStoreError> {
    row.get_ref(column)?.as_str().map_err(|_| {
        ReceiptStoreError::Conflict(format!("persisted receipt {column} is not UTF-8 text"))
    })
}

fn verified_tool_row(
    row: &rusqlite::Row<'_>,
    trusted: &TrustedKernelKeys,
) -> Result<StoredToolReceipt, ReceiptStoreError> {
    let seq = sqlite_positive_u64(row.get("seq")?, "persisted tool receipt sequence")?;
    let receipt = decode_indexed_chio_receipt(
        receipt_text(row, "raw_json")?,
        "persisted tool receipt",
        Some(seq),
        receipt_text(row, "receipt_id")?,
        receipt_text(row, "kernel_key_id")?,
        trusted,
    )?;
    Ok(StoredToolReceipt { seq, receipt })
}

fn verified_child_row(
    row: &rusqlite::Row<'_>,
    trusted: &TrustedKernelKeys,
) -> Result<StoredChildReceipt, ReceiptStoreError> {
    let seq = sqlite_positive_u64(row.get("seq")?, "persisted child receipt sequence")?;
    let stored_id = receipt_text(row, "receipt_id")?;
    let receipt = decode_verified_child_receipt(
        receipt_text(row, "raw_json")?,
        "persisted child receipt",
        Some(seq),
        trusted,
    )?;
    if stored_id != receipt.id {
        return Err(ReceiptTrustError::StoredReceiptIdMismatch {
            receipt_id: receipt.id,
        }
        .into());
    }
    Ok(StoredChildReceipt { seq, receipt })
}

impl SqliteReceiptStore {
    pub fn tool_receipt_count(&self) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, kernel_key_id, raw_json
            FROM chio_tool_receipts
            WHERE kernel_key_id IN (SELECT value FROM json_each(?1))
            "#,
        )?;
        let mut rows = statement.query(params![trusted.id_json_array()])?;
        // An index hit alone cannot establish that the receipt counts.
        let mut count = 0_u64;
        while let Some(row) = rows.next()? {
            verified_tool_row(row, &trusted)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn child_receipt_count(&self) -> Result<u64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, raw_json
            FROM chio_child_receipts
            "#,
        )?;
        let mut rows = statement.query([])?;
        let mut count = 0_u64;
        while let Some(row) = rows.next()? {
            verified_child_row(row, &trusted)?;
            count += 1;
        }
        Ok(count)
    }

    pub(crate) fn load_underwriting_appeals_by_decision(
        &self,
    ) -> Result<BTreeMap<String, Vec<UnderwritingAppealRecord>>, ReceiptStoreError> {
        let mut appeals_by_decision = BTreeMap::new();
        let connection = self.connection()?;
        for appeal in load_underwriting_appeal_rows(&connection)? {
            appeals_by_decision
                .entry(appeal.decision_id.clone())
                .or_insert_with(Vec::new)
                .push(appeal);
        }
        Ok(appeals_by_decision)
    }

    pub fn list_tool_receipts(
        &self,
        limit: usize,
        capability_id: Option<&str>,
        tool_server: Option<&str>,
        tool_name: Option<&str>,
        decision_kind: Option<&str>,
    ) -> Result<Vec<ChioReceipt>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, kernel_key_id, raw_json
            FROM chio_tool_receipts
            WHERE (?1 IS NULL OR capability_id = ?1)
              AND (?2 IS NULL OR tool_server = ?2)
              AND (?3 IS NULL OR tool_name = ?3)
              AND (?4 IS NULL OR decision_kind = ?4)
              AND kernel_key_id IN (SELECT value FROM json_each(?6))
            ORDER BY seq DESC
            LIMIT ?5
            "#,
        )?;
        let mut rows = statement.query(params![
            capability_id,
            tool_server,
            tool_name,
            decision_kind,
            crate::integer::checked::<_, i64>(limit)?,
            trusted.id_json_array(),
        ])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(verified_tool_row(row, &trusted)?.receipt);
        }
        Ok(receipts)
    }

    pub fn list_tool_receipts_with_context(
        &self,
        read_context: &ReceiptReadContext,
        limit: usize,
        capability_id: Option<&str>,
        tool_server: Option<&str>,
        tool_name: Option<&str>,
        decision_kind: Option<&str>,
    ) -> Result<Vec<ChioReceipt>, ReceiptStoreError> {
        require_admin_list_context(read_context, "tool receipt admin list")?;
        self.list_tool_receipts(limit, capability_id, tool_server, tool_name, decision_kind)
    }

    /// List all tool receipts attributed to a given subject public key.
    ///
    /// Uses the persisted `subject_key` column when present and falls back to
    /// the capability lineage join for older rows.
    pub fn list_tool_receipts_for_subject(
        &self,
        subject_key: &str,
    ) -> Result<Vec<ChioReceipt>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT r.seq, r.receipt_id, r.kernel_key_id, r.raw_json
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            WHERE COALESCE(r.subject_key, cl.subject_key) = ?1
              AND r.kernel_key_id IN (SELECT value FROM json_each(?2))
            ORDER BY r.timestamp ASC, r.seq ASC
            "#,
        )?;
        let mut rows = statement.query(params![subject_key, trusted.id_json_array()])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(verified_tool_row(row, &trusted)?.receipt);
        }
        Ok(receipts)
    }

    pub fn list_tool_receipts_for_subject_with_context(
        &self,
        read_context: &ReceiptReadContext,
        subject_key: &str,
    ) -> Result<Vec<ChioReceipt>, ReceiptStoreError> {
        require_admin_list_context(read_context, "subject receipt reputation read")?;
        self.list_tool_receipts_for_subject(subject_key)
    }

    pub fn list_tool_receipts_after_seq(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredToolReceipt>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        // Replication must stop at a refused row before advancing its cursor.
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, kernel_key_id, raw_json
            FROM chio_tool_receipts
            WHERE seq > ?1
            ORDER BY seq ASC
            LIMIT ?2
            "#,
        )?;
        let mut rows = statement.query(params![
            crate::integer::checked::<_, i64>(after_seq)?,
            crate::integer::checked::<_, i64>(limit)?,
        ])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(verified_tool_row(row, &trusted)?);
        }
        Ok(receipts)
    }

    pub fn list_tool_receipts_after_seq_with_context(
        &self,
        read_context: &ReceiptReadContext,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredToolReceipt>, ReceiptStoreError> {
        require_admin_list_context(read_context, "tool receipt replication read")?;
        self.list_tool_receipts_after_seq(after_seq, limit)
    }

    pub fn list_child_receipts(
        &self,
        limit: usize,
        session_id: Option<&str>,
        parent_request_id: Option<&str>,
        request_id: Option<&str>,
        operation_kind: Option<&str>,
        terminal_state: Option<&str>,
    ) -> Result<Vec<ChildRequestReceipt>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, raw_json
            FROM chio_child_receipts
            WHERE (?1 IS NULL OR session_id = ?1)
              AND (?2 IS NULL OR parent_request_id = ?2)
              AND (?3 IS NULL OR request_id = ?3)
              AND (?4 IS NULL OR operation_kind = ?4)
              AND (?5 IS NULL OR terminal_state = ?5)
            ORDER BY seq DESC
            LIMIT ?6
            "#,
        )?;
        let mut rows = statement.query(params![
            session_id,
            parent_request_id,
            request_id,
            operation_kind,
            terminal_state,
            crate::integer::checked::<_, i64>(limit)?,
        ])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(verified_child_row(row, &trusted)?.receipt);
        }
        Ok(receipts)
    }

    // Six optional SQL filter columns plus the admin read context; the
    // positional list mirrors list_child_receipts by design.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the existing explicit boundary parameters together; changing the owning API is separate from enforcing unsafe and panic rules."
    )]
    pub fn list_child_receipts_with_context(
        &self,
        read_context: &ReceiptReadContext,
        limit: usize,
        session_id: Option<&str>,
        parent_request_id: Option<&str>,
        request_id: Option<&str>,
        operation_kind: Option<&str>,
        terminal_state: Option<&str>,
    ) -> Result<Vec<ChildRequestReceipt>, ReceiptStoreError> {
        require_admin_list_context(read_context, "child receipt admin list")?;
        self.list_child_receipts(
            limit,
            session_id,
            parent_request_id,
            request_id,
            operation_kind,
            terminal_state,
        )
    }

    pub fn list_child_receipts_after_seq(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredChildReceipt>, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            r#"
            SELECT seq, receipt_id, raw_json
            FROM chio_child_receipts
            WHERE seq > ?1
            ORDER BY seq ASC
            LIMIT ?2
            "#,
        )?;
        let mut rows = statement.query(params![
            crate::integer::checked::<_, i64>(after_seq)?,
            crate::integer::checked::<_, i64>(limit)?,
        ])?;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            receipts.push(verified_child_row(row, &trusted)?);
        }
        Ok(receipts)
    }

    pub fn list_child_receipts_after_seq_with_context(
        &self,
        read_context: &ReceiptReadContext,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredChildReceipt>, ReceiptStoreError> {
        require_admin_list_context(read_context, "child receipt replication read")?;
        self.list_child_receipts_after_seq(after_seq, limit)
    }
}
