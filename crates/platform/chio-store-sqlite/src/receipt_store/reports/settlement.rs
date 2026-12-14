// Settlement reconciliation report query.

use super::*;

impl SqliteReceiptStore {
    pub fn query_settlement_reconciliation_report(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<SettlementReconciliationReport, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "settlement reconciliation report",
        )?;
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
        let row_limit = query.settlement_limit_or_default();

        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(&format!(
            r#"
            SELECT r.seq, r.raw_json,
                COALESCE(r.subject_key, cl.subject_key),
                COALESCE(sr.reconciliation_state, 'open'),
                sr.note, sr.updated_at,
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN settlement_reconciliations sr ON r.receipt_id = sr.receipt_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?7))
              AND json_extract(r.raw_json, '$.metadata.financial.settlement_status') IN ('pending', 'failed')
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
            ORDER BY r.timestamp DESC, r.seq DESC
            "#,
        ))?;
        let mut rows = statement.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            trusted.id_json_array(),
        ])?;
        let mut receipts = Vec::new();
        let mut matching_receipts = 0_u64;
        let mut pending_receipts = 0_u64;
        let mut failed_receipts = 0_u64;
        let mut actionable_receipts = 0_u64;
        let mut reconciled_receipts = 0_u64;
        // Verify the complete ordered population in one cursor. Only the page
        // is capped, so a bad receipt beyond that page also refuses the totals.
        while let Some(row) = rows.next()? {
            let receipt = verified_report_receipt(row, &trusted)?;
            let financial = receipt
                .metadata
                .as_ref()
                .and_then(|value| value.get("financial"))
                .ok_or_else(|| ReceiptStoreError::Conflict("missing settlement metadata".into()))?;
            let status = financial
                .get("settlement_status")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ReceiptStoreError::Conflict("missing settlement status".into()))?;
            let settlement_status = parse_settlement_status(status)?;
            match settlement_status {
                SettlementStatus::Pending => pending_receipts += 1,
                SettlementStatus::Failed => failed_receipts += 1,
                _ => {
                    return Err(ReceiptStoreError::Conflict(
                        "settlement status differs from selected row".into(),
                    ))
                }
            }
            let reconciliation_state =
                parse_settlement_reconciliation_state(report_text(row.get_ref(3)?)?)?;
            let action_required = settlement_reconciliation_action_required(
                settlement_status.clone(),
                reconciliation_state,
            );
            matching_receipts += 1;
            actionable_receipts += u64::from(action_required);
            reconciled_receipts +=
                u64::from(reconciliation_state == SettlementReconciliationState::Reconciled);
            if receipts.len() >= row_limit {
                continue;
            }
            let optional_text = |name: &str| {
                financial
                    .get(name)
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            ReceiptStoreError::Conflict(format!("invalid signed settlement {name}"))
                        })
                    })
                    .transpose()
            };
            // A signed u64 amount need not fit in a SQLite INTEGER.
            let cost_charged = financial
                .get("cost_charged")
                .filter(|value| !value.is_null())
                .map(|value| {
                    value.as_u64().ok_or_else(|| {
                        ReceiptStoreError::Conflict("invalid signed settlement charge".into())
                    })
                })
                .transpose()?;
            let budget_authority = receipt.financial_budget_authority_metadata();
            receipts.push(SettlementReconciliationRow {
                receipt_id: receipt.id,
                timestamp: receipt.timestamp,
                capability_id: receipt.capability_id,
                subject_key: row.get(2)?,
                tool_server: receipt.tool_server,
                tool_name: receipt.tool_name,
                payment_reference: optional_text("payment_reference")?,
                settlement_status,
                cost_charged,
                currency: optional_text("currency")?,
                budget_authority,
                reconciliation_state,
                action_required,
                note: row.get(4)?,
                updated_at: row
                    .get::<_, Option<i64>>(5)?
                    .map(|value| u64::try_from(value.max(0)).unwrap_or_default()),
            });
        }

        Ok(SettlementReconciliationReport {
            summary: SettlementReconciliationSummary {
                matching_receipts,
                returned_receipts: crate::integer::count(receipts.len()),
                pending_receipts,
                failed_receipts,
                actionable_receipts,
                reconciled_receipts,
                truncated: matching_receipts > crate::integer::count(receipts.len()),
            },
            receipts,
        })
    }
}
