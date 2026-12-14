// Metered billing summary and evidence-record loading.

use super::*;

pub(super) fn empty_metered_summary() -> BehavioralFeedMeteredBillingSummary {
    BehavioralFeedMeteredBillingSummary {
        metered_receipts: 0,
        evidence_attached_receipts: 0,
        missing_evidence_receipts: 0,
        over_quoted_units_receipts: 0,
        over_max_billed_units_receipts: 0,
        over_quoted_cost_receipts: 0,
        financial_mismatch_receipts: 0,
        actionable_receipts: 0,
        reconciled_receipts: 0,
    }
}

impl SqliteReceiptStore {
    /// The caller owns the read transaction through page construction.
    pub(super) fn query_metered_billing_summary_on_connection(
        connection: &Connection,
        query: &OperatorReportQuery,
        trusted: &TrustedKernelKeys,
    ) -> Result<BehavioralFeedMeteredBillingSummary, ReceiptStoreError> {
        require_admin_receipt_read_context(query.read_context.as_ref(), "metered billing summary")?;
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

        // Selecting only metered objects would hide bad shapes and orphaned
        // diagnostics. Decode first and count only actual metered transactions.
        let mut stmt = connection.prepare(&format!(
            r#"
            SELECT r.seq, r.raw_json, COALESCE(mbr.reconciliation_state, 'open'),
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN metered_billing_reconciliations mbr ON r.receipt_id = mbr.receipt_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?7))
              AND (json_type(r.raw_json, '$.metadata.governed_transaction') IS NOT NULL
                OR json_type(r.raw_json, '$.metadata.governed_transaction_diagnostics') IS NOT NULL)
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
        "#
        ))?;
        let mut rows = stmt.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            trusted.id_json_array(),
        ])?;
        let mut summary = empty_metered_summary();
        while let Some(row) = rows.next()? {
            let (receipt, projection) = report_receipt(row, trusted)?;
            let Some(metered) = projection
                .as_ref()
                .and_then(|p| p.strong.metered_billing.as_ref())
            else {
                continue;
            };
            Self::observe_metered_receipt(
                connection,
                &mut summary,
                &receipt,
                metered,
                parse_metered_billing_reconciliation_state(&row.get::<_, String>(2)?)?,
            )?;
        }
        Ok(summary)
    }

    /// Use the same comparison (including full-width units) for every total
    /// and the row that the behavioral feed may retain for its page.
    pub(super) fn observe_metered_receipt(
        connection: &Connection,
        summary: &mut BehavioralFeedMeteredBillingSummary,
        receipt: &ChioReceipt,
        metered: &chio_core::receipt::governance::MeteredBillingReceiptMetadata,
        reconciliation_state: MeteredBillingReconciliationState,
    ) -> Result<BehavioralFeedMeteredBillingRow, ReceiptStoreError> {
        let evidence =
            Self::load_metered_billing_evidence_record_on_connection(connection, &receipt.id)?;
        let analysis = analyze_metered_billing_reconciliation(
            metered,
            extract_financial_metadata(receipt).as_ref(),
            evidence.as_ref(),
            reconciliation_state,
        );
        summary.metered_receipts += 1;
        summary.evidence_attached_receipts += u64::from(evidence.is_some());
        summary.missing_evidence_receipts += u64::from(analysis.evidence_missing);
        summary.over_quoted_units_receipts += u64::from(analysis.exceeds_quoted_units);
        summary.over_max_billed_units_receipts += u64::from(analysis.exceeds_max_billed_units);
        summary.over_quoted_cost_receipts += u64::from(analysis.exceeds_quoted_cost);
        summary.financial_mismatch_receipts += u64::from(analysis.financial_mismatch);
        summary.actionable_receipts += u64::from(analysis.action_required);
        summary.reconciled_receipts +=
            u64::from(reconciliation_state == MeteredBillingReconciliationState::Reconciled);
        Ok(BehavioralFeedMeteredBillingRow {
            reconciliation_state,
            action_required: analysis.action_required,
            evidence_missing: analysis.evidence_missing,
            exceeds_quoted_units: analysis.exceeds_quoted_units,
            exceeds_max_billed_units: analysis.exceeds_max_billed_units,
            exceeds_quoted_cost: analysis.exceeds_quoted_cost,
            financial_mismatch: analysis.financial_mismatch,
            evidence,
        })
    }

    fn load_metered_billing_evidence_record_on_connection(
        connection: &Connection,
        receipt_id: &str,
    ) -> Result<Option<MeteredBillingEvidenceRecord>, ReceiptStoreError> {
        connection
            .prepare_cached(
                r#"
                SELECT
                    adapter_kind,
                    evidence_id,
                    observed_units,
                    billed_cost_units,
                    billed_cost_currency,
                    evidence_sha256,
                    recorded_at
                FROM metered_billing_reconciliations
                WHERE receipt_id = ?1
                "#,
            )?
            .query_row(params![receipt_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .optional()?
            .map(
                |(
                    adapter_kind,
                    evidence_id,
                    observed_units,
                    billed_cost_units,
                    billed_cost_currency,
                    evidence_sha256,
                    recorded_at,
                )| {
                    Ok(MeteredBillingEvidenceRecord {
                        usage_evidence:
                            chio_core::receipt::governance::MeteredUsageEvidenceReceiptMetadata {
                                evidence_kind: adapter_kind,
                                evidence_id,
                                observed_units: u64::try_from(observed_units.max(0))
                                    .unwrap_or_default(),
                                evidence_sha256,
                            },
                        billed_cost: chio_core::capability::scope::MonetaryAmount {
                            units: u64::try_from(billed_cost_units.max(0)).unwrap_or_default(),
                            currency: billed_cost_currency,
                        },
                        recorded_at: u64::try_from(recorded_at.max(0)).unwrap_or_default(),
                    })
                },
            )
            .transpose()
    }
}
