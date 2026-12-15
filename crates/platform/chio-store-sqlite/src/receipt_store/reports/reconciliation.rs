// Settlement and metered-billing reconciliation upserts and the metered-billing reconciliation report.

use super::*;

/// Check the receipt on the same writer transaction as the reconciliation.
fn reconciliation_receipt(
    transaction: &rusqlite::Transaction<'_>,
    receipt_id: &str,
    trusted: &TrustedKernelKeys,
) -> Result<ChioReceipt, ReceiptStoreError> {
    let mut statement = transaction.prepare(
        "SELECT seq, raw_json, receipt_id AS stored_receipt_id, kernel_key_id
         FROM chio_tool_receipts
         WHERE receipt_id = ?1 AND kernel_key_id IN (SELECT value FROM json_each(?2))",
    )?;
    let mut rows = statement.query(params![receipt_id, trusted.id_json_array()])?;
    let row = rows.next()?.ok_or_else(|| {
        ReceiptStoreError::NotFound(format!("receipt {receipt_id} does not exist"))
    })?;
    let receipt = indexed_receipt(row, trusted)?;
    if receipt.id != receipt_id {
        return Err(ReceiptTrustError::StoredReceiptIdMismatch {
            receipt_id: receipt.id,
        }
        .into());
    }
    Ok(receipt)
}

impl SqliteReceiptStore {
    pub fn upsert_settlement_reconciliation(
        &self,
        receipt_id: &str,
        reconciliation_state: SettlementReconciliationState,
        note: Option<&str>,
    ) -> Result<i64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let updated_at = unix_timestamp_now_i64(&self.clock)?;
        let receipt_id_owned = receipt_id.to_string();
        let note_owned = note.map(ToString::to_string);
        self.writer_handle_with_trust(&trusted)
            .run_write(move |connection| {
                let transaction = connection.transaction()?;
                reconciliation_receipt(&transaction, &receipt_id_owned, &trusted)?;
                transaction.execute(
                    r#"
                INSERT INTO settlement_reconciliations (
                    receipt_id,
                    reconciliation_state,
                    note,
                    updated_at
                ) VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(receipt_id) DO UPDATE SET
                    reconciliation_state = excluded.reconciliation_state,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                "#,
                    params![
                        receipt_id_owned,
                        settlement_reconciliation_state_text(reconciliation_state),
                        note_owned,
                        updated_at
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })?;

        Ok(updated_at)
    }

    /// Insert the settlement reconciliation of a stored receipt unless a row
    /// already exists for it. Returns whether this call created the row; an
    /// existing row is left unchanged. The receipt check and the insert run in
    /// one writer transaction.
    pub fn insert_settlement_reconciliation_if_absent(
        &self,
        receipt_id: &str,
        reconciliation_state: SettlementReconciliationState,
        note: Option<&str>,
    ) -> Result<bool, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let updated_at = unix_timestamp_now_i64(&self.clock)?;
        let receipt_id_owned = receipt_id.to_string();
        let note_owned = note.map(ToString::to_string);
        self.writer_handle_with_trust(&trusted)
            .run_write(move |connection| {
                let transaction = connection.transaction()?;
                reconciliation_receipt(&transaction, &receipt_id_owned, &trusted)?;
                let inserted = transaction.execute(
                    r#"
                INSERT INTO settlement_reconciliations (
                    receipt_id,
                    reconciliation_state,
                    note,
                    updated_at
                ) VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(receipt_id) DO NOTHING
                "#,
                    params![
                        receipt_id_owned,
                        settlement_reconciliation_state_text(reconciliation_state),
                        note_owned,
                        updated_at
                    ],
                )?;
                transaction.commit()?;
                Ok(inserted == 1)
            })
    }

    pub fn upsert_metered_billing_reconciliation(
        &self,
        receipt_id: &str,
        evidence: &MeteredBillingEvidenceRecord,
        reconciliation_state: MeteredBillingReconciliationState,
        note: Option<&str>,
    ) -> Result<i64, ReceiptStoreError> {
        let trusted = self.trusted_kernel_keys()?;
        let updated_at = unix_timestamp_now_i64(&self.clock)?;
        let receipt_id_owned = receipt_id.to_string();
        let evidence_owned = evidence.clone();
        let note_owned = note.map(ToString::to_string);
        self.writer_handle_with_trust(&trusted)
            .run_write(move |connection| {
                let transaction = connection.transaction()?;
                let evidence = &evidence_owned;
                let receipt_id = receipt_id_owned.as_str();
                let receipt = reconciliation_receipt(&transaction, receipt_id, &trusted)?;
                let governed = extract_governed_transaction_metadata(receipt.metadata.as_ref())?
                    .ok_or_else(|| {
                        ReceiptStoreError::Conflict(format!(
                            "receipt {receipt_id} does not carry governed transaction metadata"
                        ))
                    })?;
                if governed.transaction.metered_billing.is_none() {
                    return Err(ReceiptStoreError::Conflict(format!(
                        "receipt {receipt_id} does not carry metered billing context"
                    )));
                }

                let existing_receipt = transaction
                    .query_row(
                        r#"
                SELECT receipt_id
                FROM metered_billing_reconciliations
                WHERE adapter_kind = ?1 AND evidence_id = ?2
                "#,
                        params![
                            &evidence.usage_evidence.evidence_kind,
                            &evidence.usage_evidence.evidence_id
                        ],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                if let Some(existing_receipt) = existing_receipt {
                    if existing_receipt != receipt_id {
                        return Err(ReceiptStoreError::Conflict(format!(
                            "metered billing evidence {}/{} is already attached to receipt {}",
                            evidence.usage_evidence.evidence_kind,
                            evidence.usage_evidence.evidence_id,
                            existing_receipt
                        )));
                    }
                }

                transaction.execute(
                    r#"
                INSERT INTO metered_billing_reconciliations (
                    receipt_id,
                    adapter_kind,
                    evidence_id,
                    observed_units,
                    billed_cost_units,
                    billed_cost_currency,
                    evidence_sha256,
                    recorded_at,
                    reconciliation_state,
                    note,
                    updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(receipt_id) DO UPDATE SET
                    adapter_kind = excluded.adapter_kind,
                    evidence_id = excluded.evidence_id,
                    observed_units = excluded.observed_units,
                    billed_cost_units = excluded.billed_cost_units,
                    billed_cost_currency = excluded.billed_cost_currency,
                    evidence_sha256 = excluded.evidence_sha256,
                    recorded_at = excluded.recorded_at,
                    reconciliation_state = excluded.reconciliation_state,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                "#,
                    params![
                        receipt_id_owned,
                        &evidence.usage_evidence.evidence_kind,
                        &evidence.usage_evidence.evidence_id,
                        crate::integer::checked::<_, i64>(evidence.usage_evidence.observed_units)?,
                        crate::integer::checked::<_, i64>(evidence.billed_cost.units)?,
                        &evidence.billed_cost.currency,
                        evidence.usage_evidence.evidence_sha256.as_deref(),
                        crate::integer::checked::<_, i64>(evidence.recorded_at)?,
                        metered_billing_reconciliation_state_text(reconciliation_state),
                        note_owned,
                        updated_at
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })?;

        Ok(updated_at)
    }

    pub fn query_metered_billing_reconciliation_report(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<MeteredBillingReconciliationReport, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "metered billing reconciliation report",
        )?;
        // The summary verifies both governed blocks for every filtered row,
        // including rows beyond the page. Keep its snapshot pinned through the
        // limited projection so a later write cannot change the selected set.
        let trusted = self.trusted_kernel_keys()?;
        let mut connection = self.connection()?;
        let snapshot = connection.transaction()?;
        let summary =
            Self::query_metered_billing_summary_on_connection(&snapshot, query, &trusted)?;
        let receipts = Self::metered_billing_reconciliation_page(&snapshot, query, &trusted)?;
        snapshot.commit()?;

        Ok(MeteredBillingReconciliationReport {
            summary: MeteredBillingReconciliationSummary {
                matching_receipts: summary.metered_receipts,
                returned_receipts: crate::integer::count(receipts.len()),
                evidence_attached_receipts: summary.evidence_attached_receipts,
                missing_evidence_receipts: summary.missing_evidence_receipts,
                over_quoted_units_receipts: summary.over_quoted_units_receipts,
                over_max_billed_units_receipts: summary.over_max_billed_units_receipts,
                over_quoted_cost_receipts: summary.over_quoted_cost_receipts,
                financial_mismatch_receipts: summary.financial_mismatch_receipts,
                actionable_receipts: summary.actionable_receipts,
                reconciled_receipts: summary.reconciled_receipts,
                truncated: summary.metered_receipts > crate::integer::count(receipts.len()),
            },
            receipts,
        })
    }

    fn metered_billing_reconciliation_page(
        connection: &Connection,
        query: &OperatorReportQuery,
        trusted: &TrustedKernelKeys,
    ) -> Result<Vec<MeteredBillingReconciliationRow>, ReceiptStoreError> {
        let capability_id = query.capability_id.as_deref();
        let tool_server = query.tool_server.as_deref();
        let tool_name = query.tool_name.as_deref();
        let since = query
            .since
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let until = query
            .until
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let agent_subject = query.agent_subject.as_deref();
        let row_limit = query.metered_limit_or_default();

        let rows_sql = format!(
            r#"
            SELECT
                r.seq,
                r.raw_json,
                COALESCE(r.subject_key, cl.subject_key),
                mbr.adapter_kind,
                mbr.evidence_id,
                mbr.observed_units,
                mbr.billed_cost_units,
                mbr.billed_cost_currency,
                mbr.evidence_sha256,
                mbr.recorded_at,
                COALESCE(mbr.reconciliation_state, 'open'),
                mbr.note,
                mbr.updated_at,
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN metered_billing_reconciliations mbr ON r.receipt_id = mbr.receipt_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?8))
              AND json_type(r.raw_json, '$.metadata.governed_transaction.metered_billing') = 'object'
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
            ORDER BY r.timestamp DESC, r.seq DESC
            LIMIT ?7
        "#
        );

        let mut stmt = connection.prepare(&rows_sql)?;
        let mut rows = stmt.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            crate::integer::checked::<_, i64>(row_limit)?,
            trusted.id_json_array(),
        ])?;

        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            let (receipt, projection) = report_receipt(row, trusted)?;
            let metered = projection
                .and_then(|projection| projection.strong.metered_billing)
                .ok_or_else(|| {
                    ReceiptStoreError::Canonical(
                        "invalid stored governed transaction metadata".into(),
                    )
                })?;
            let financial = extract_financial_metadata(&receipt);
            let evidence = metered_billing_evidence_record_from_columns(
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
            );
            let reconciliation_state =
                parse_metered_billing_reconciliation_state(&row.get::<_, String>(10)?)?;
            let analysis = analyze_metered_billing_reconciliation(
                &metered,
                financial.as_ref(),
                evidence.as_ref(),
                reconciliation_state,
            );
            let budget_authority = receipt.financial_budget_authority_metadata();

            receipts.push(MeteredBillingReconciliationRow {
                receipt_id: receipt.id,
                timestamp: receipt.timestamp,
                capability_id: receipt.capability_id,
                subject_key: row.get(2)?,
                tool_server: receipt.tool_server,
                tool_name: receipt.tool_name,
                settlement_mode: metered.settlement_mode,
                provider: metered.quote.provider.clone(),
                quote_id: metered.quote.quote_id.clone(),
                billing_unit: metered.quote.billing_unit.clone(),
                quoted_units: metered.quote.quoted_units,
                quoted_cost: metered.quote.quoted_cost.clone(),
                max_billed_units: metered.max_billed_units,
                financial_cost_charged: financial.as_ref().map(|value| value.cost_charged),
                financial_currency: financial.as_ref().map(|value| value.currency.clone()),
                budget_authority,
                evidence,
                reconciliation_state,
                action_required: analysis.action_required,
                evidence_missing: analysis.evidence_missing,
                exceeds_quoted_units: analysis.exceeds_quoted_units,
                exceeds_max_billed_units: analysis.exceeds_max_billed_units,
                exceeds_quoted_cost: analysis.exceeds_quoted_cost,
                financial_mismatch: analysis.financial_mismatch,
                note: row.get(11)?,
                updated_at: row
                    .get::<_, Option<i64>>(12)?
                    .map(|value| u64::try_from(value.max(0)).unwrap_or_default()),
            });
        }

        Ok(receipts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt_store::reports::governed_population_tests::{metered_metadata, population};
    use crate::receipt_store::tests::support::test_trusted;
    use serde_json::{json, Value};

    fn query() -> OperatorReportQuery {
        OperatorReportQuery {
            metered_limit: Some(1),
            read_context: Some(ReceiptReadContext::local_operator_admin_all()),
            ..OperatorReportQuery::default()
        }
    }

    #[test]
    fn reconciliation_validates_older_metered_diagnostics_before_returning_one_row(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut older = metered_metadata();
        older.as_object_mut().ok_or("missing metadata")?.insert(
            "governed_transaction_diagnostics".into(),
            json!({"lineageReferences": {"private": "never echo"}}),
        );
        let (_dir, store) = population(older, metered_metadata())?;
        let mut query = query();
        assert!(matches!(
            store.query_metered_billing_reconciliation_report(&query),
            Err(ReceiptStoreError::Canonical(message))
                if message == "invalid stored governed transaction diagnostics"
        ));
        query.since = Some(2_000);
        let report = store.query_metered_billing_reconciliation_report(&query)?;
        assert_eq!(report.summary.matching_receipts, 1);
        assert_eq!(report.receipts.first().map(|r| r.timestamp), Some(2_000));
        assert!(!report.summary.truncated);
        query.read_context = None;
        assert!(matches!(
            store.query_metered_billing_reconciliation_report(&query),
            Err(ReceiptStoreError::ReadBoundary(_))
        ));
        Ok(())
    }

    #[test]
    fn reconciliation_distinguishes_missing_and_null_metered_billing(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut older = metered_metadata();
        *older
            .pointer_mut("/governed_transaction/metered_billing")
            .ok_or("missing metered billing")? = Value::Null;
        let (_dir, store) = population(older, metered_metadata())?;
        assert!(matches!(
            store.query_metered_billing_reconciliation_report(&query()),
            Err(ReceiptStoreError::Canonical(message))
                if message == "invalid stored governed transaction metadata"
        ));
        let mut newer = metered_metadata();
        newer
            .get_mut("governed_transaction")
            .and_then(Value::as_object_mut)
            .and_then(|transaction| transaction.remove("metered_billing"))
            .ok_or("missing metered billing")?;
        let (_dir, store) = population(metered_metadata(), newer)?;
        let report = store.query_metered_billing_reconciliation_report(&query())?;
        assert_eq!(report.summary.matching_receipts, 1);
        assert_eq!(report.receipts.first().map(|r| r.timestamp), Some(1_000));
        assert!(!report.summary.truncated);
        Ok(())
    }

    #[test]
    fn reconciliation_summary_and_page_share_the_snapshot_across_a_writer_commit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, store) = population(metered_metadata(), metered_metadata())?;
        let query = query();
        let mut reader = store.connection()?;
        let snapshot = reader.transaction()?;
        let summary = SqliteReceiptStore::query_metered_billing_summary_on_connection(
            &snapshot,
            &query,
            test_trusted(),
        )?;
        assert_eq!(summary.metered_receipts, 2);
        assert_eq!(summary.missing_evidence_receipts, 2);
        let newest: String = snapshot.query_row(
            "SELECT receipt_id FROM chio_tool_receipts ORDER BY timestamp DESC, seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )?;
        store.upsert_metered_billing_reconciliation(
            &newest,
            &MeteredBillingEvidenceRecord {
                usage_evidence:
                    chio_core::receipt::governance::MeteredUsageEvidenceReceiptMetadata {
                        evidence_kind: "test".into(),
                        evidence_id: "usage".into(),
                        observed_units: 100,
                        evidence_sha256: None,
                    },
                billed_cost: chio_core::capability::scope::MonetaryAmount {
                    units: 400,
                    currency: "USD".into(),
                },
                recorded_at: 2_001,
            },
            MeteredBillingReconciliationState::Reconciled,
            Some("confirmed"),
        )?;
        let page = SqliteReceiptStore::metered_billing_reconciliation_page(
            &snapshot,
            &query,
            test_trusted(),
        )?;
        assert_eq!(page.len(), 1);
        let row = page.first().ok_or("missing snapshot row")?;
        assert_eq!(row.receipt_id, newest);
        assert!(row.evidence_missing);
        assert_eq!(
            row.reconciliation_state,
            MeteredBillingReconciliationState::Open
        );
        snapshot.commit()?;

        let current = store.query_metered_billing_reconciliation_report(&query)?;
        assert_eq!(current.summary.matching_receipts, 2);
        assert_eq!(current.summary.returned_receipts, 1);
        assert_eq!(current.summary.missing_evidence_receipts, 1);
        assert_eq!(current.summary.reconciled_receipts, 1);
        assert!(current.summary.truncated);
        let row = current.receipts.first().ok_or("missing current row")?;
        assert_eq!(row.receipt_id, newest);
        assert!(!row.evidence_missing);
        assert_eq!(row.note.as_deref(), Some("confirmed"));
        assert_eq!(
            row.reconciliation_state,
            MeteredBillingReconciliationState::Reconciled
        );
        Ok(())
    }
}
