// Compliance report query.

use super::*;

impl SqliteReceiptStore {
    /// Compliance coverage over receipts under a currently trusted kernel key.
    /// Every counted receipt is re-verified under its enrolled key in the same
    /// read snapshot; one that fails refuses the report.
    pub fn query_compliance_report(
        &self,
        query: &OperatorReportQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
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
        let trusted_kernel_ids = trusted.id_json_array();

        let summary_sql = r#"
            SELECT
                COUNT(*) AS matching_receipts,
                COALESCE(SUM(
                    CASE
                        WHEN EXISTS(
                            SELECT 1
                            FROM kernel_checkpoints kc
                            WHERE r.seq BETWEEN kc.batch_start_seq AND kc.batch_end_seq
                        ) THEN 1
                        ELSE 0
                    END
                ), 0) AS evidence_ready_receipts,
                COALESCE(SUM(CASE WHEN cl.capability_id IS NOT NULL THEN 1 ELSE 0 END), 0) AS lineage_covered_receipts,
                COALESCE(SUM(
                    CASE
                        WHEN json_extract(r.raw_json, '$.metadata.financial.settlement_status') = 'pending' THEN 1
                        ELSE 0
                    END
                ), 0) AS pending_settlement_receipts,
                COALESCE(SUM(
                    CASE
                        WHEN json_extract(r.raw_json, '$.metadata.financial.settlement_status') = 'failed' THEN 1
                        ELSE 0
                    END
                ), 0) AS failed_settlement_receipts
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            WHERE (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
              AND r.kernel_key_id IN (SELECT value FROM json_each(?7))
        "#;
        let verify_sql = r#"
            SELECT r.seq, r.kernel_key_id, r.raw_json
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            WHERE (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
              AND r.kernel_key_id IN (SELECT value FROM json_each(?7))
        "#;
        let bound = params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            trusted_kernel_ids
        ];
        let connection = self.connection()?;
        let snapshot = rusqlite::Transaction::new_unchecked(
            &connection,
            rusqlite::TransactionBehavior::Deferred,
        )?;
        verify_trusted_tool_rows(&snapshot, verify_sql, bound, "compliance receipt", trusted)?;

        let (
            matching_receipts,
            evidence_ready_receipts,
            lineage_covered_receipts,
            pending_settlement_receipts,
            failed_settlement_receipts,
        ) = snapshot.query_row(summary_sql, bound, |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?.max(0)).unwrap_or_default(),
                u64::try_from(row.get::<_, i64>(1)?.max(0)).unwrap_or_default(),
                u64::try_from(row.get::<_, i64>(2)?.max(0)).unwrap_or_default(),
                u64::try_from(row.get::<_, i64>(3)?.max(0)).unwrap_or_default(),
                u64::try_from(row.get::<_, i64>(4)?.max(0)).unwrap_or_default(),
            ))
        })?;

        // Both subtrahends count subsets of matching_receipts in the same SQL
        // aggregate, so neither subtraction can underflow.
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
