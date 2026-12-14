// Compliance report query.

use super::*;

impl SqliteReceiptStore {
    pub fn query_compliance_report(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<ComplianceReport, ReceiptStoreError> {
        require_admin_receipt_read_context(query.read_context.as_ref(), "compliance report")?;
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

        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(&format!(
            r#"
            SELECT r.seq, r.raw_json,
                EXISTS(
                    SELECT 1 FROM kernel_checkpoints kc
                    WHERE r.seq BETWEEN kc.batch_start_seq AND kc.batch_end_seq
                ),
                cl.capability_id IS NOT NULL,
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?7))
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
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
        // All counters cover subsets of the same verified SQLite rows.
        let mut matching_receipts = 0_u64;
        let mut evidence_ready_receipts = 0_u64;
        let mut lineage_covered_receipts = 0_u64;
        let mut pending_settlement_receipts = 0_u64;
        let mut failed_settlement_receipts = 0_u64;
        while let Some(row) = rows.next()? {
            let receipt = verified_report_receipt(row, &trusted)?;
            matching_receipts += 1;
            evidence_ready_receipts += u64::from(row.get::<_, bool>(2)?);
            lineage_covered_receipts += u64::from(row.get::<_, bool>(3)?);
            match receipt
                .metadata
                .as_ref()
                .and_then(|value| value.get("financial"))
                .and_then(|value| value.get("settlement_status"))
                .and_then(serde_json::Value::as_str)
            {
                Some("pending") => pending_settlement_receipts += 1,
                Some("failed") => failed_settlement_receipts += 1,
                _ => {}
            }
        }

        let uncheckpointed_receipts = matching_receipts.saturating_sub(evidence_ready_receipts);
        let lineage_gap_receipts = matching_receipts.saturating_sub(lineage_covered_receipts);
        let export_query = query
            .to_evidence_export_query()
            .map_err(ReceiptStoreError::ReadBoundary)?;

        Ok(ComplianceReport {
            matching_receipts,
            evidence_ready_receipts,
            uncheckpointed_receipts,
            checkpoint_coverage_rate: ratio_option(evidence_ready_receipts, matching_receipts),
            lineage_covered_receipts,
            lineage_gap_receipts,
            lineage_coverage_rate: ratio_option(lineage_covered_receipts, matching_receipts),
            pending_settlement_receipts,
            failed_settlement_receipts,
            direct_evidence_export_supported: query.direct_evidence_export_supported(),
            child_receipt_scope: export_query.child_receipt_scope(),
            proofs_complete: uncheckpointed_receipts == 0,
            export_query: export_query.clone(),
            export_scope_note: compliance_export_scope_note(query, &export_query),
        })
    }
}
