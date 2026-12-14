// Behavioral feed receipt queries and the credit-loss receipt selection.

use super::*;

impl SqliteReceiptStore {
    pub fn query_behavioral_feed_receipts(
        &self,
        query: &BehavioralFeedQuery,
    ) -> Result<
        (
            BehavioralFeedSettlementSummary,
            BehavioralFeedGovernedActionSummary,
            BehavioralFeedMeteredBillingSummary,
            BehavioralFeedReceiptSelection,
        ),
        ReceiptStoreError,
    > {
        require_admin_receipt_read_context(query.read_context.as_ref(), "behavioral feed report")?;
        let result = self.behavioral_receipts(query, query.receipt_limit_or_default(), false)?;
        Ok((
            result.settlements,
            result.governed_actions,
            result.metered_billing,
            result.selection,
        ))
    }

    pub fn query_recent_credit_loss_receipts(
        &self,
        query: &BehavioralFeedQuery,
        limit: usize,
    ) -> Result<(u64, Vec<BehavioralFeedReceiptRow>), ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "recent credit loss receipts",
        )?;
        let row_limit = limit.max(1);
        // Preserve the prior SQLite LIMIT range check for this uncapped API.
        crate::integer::checked::<_, i64>(row_limit)?;
        let selection = self.behavioral_receipts(query, row_limit, true)?.selection;
        Ok((selection.matching_receipts, selection.receipts))
    }

    fn behavioral_receipts(
        &self,
        query: &BehavioralFeedQuery,
        row_limit: usize,
        losses_only: bool,
    ) -> Result<BehavioralReceipts, ReceiptStoreError> {
        let operator_query = query.to_operator_report_query();
        let capability_id = operator_query.capability_id.as_deref();
        let tool_server = operator_query.tool_server.as_deref();
        let tool_name = operator_query.tool_name.as_deref();
        let since = operator_query
            .since
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let until = operator_query
            .until
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let agent_subject = operator_query.agent_subject.as_deref();

        let trusted = self.trusted_kernel_keys()?;
        let capability_keys = self.capability_issuer_keys()?;
        let mut connection = self.connection()?;
        let snapshot = connection.transaction()?;
        let mut stmt = snapshot.prepare(&format!(r#"
            SELECT r.seq, r.raw_json,
                   COALESCE(sr.reconciliation_state, 'open'),
                   COALESCE(mbr.reconciliation_state, 'open'),
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN settlement_reconciliations sr ON r.receipt_id = sr.receipt_id
            LEFT JOIN metered_billing_reconciliations mbr ON r.receipt_id = mbr.receipt_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?8))
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
              AND (
                    NOT ?7
                    OR json_extract(r.raw_json, '$.metadata.financial.settlement_status') = 'failed'
                    OR (
                        json_extract(r.raw_json, '$.metadata.financial.settlement_status') = 'pending'
                        AND COALESCE(sr.reconciliation_state, 'open') NOT IN ('reconciled', 'ignored')
                    )
              )
            ORDER BY r.timestamp DESC, r.seq DESC
        "#))?;
        let mut rows = stmt.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            losses_only,
            trusted.id_json_array(),
        ])?;
        let mut settlements = BehavioralFeedSettlementSummary {
            pending_receipts: 0,
            settled_receipts: 0,
            failed_receipts: 0,
            not_applicable_receipts: 0,
            actionable_receipts: 0,
            reconciled_receipts: 0,
        };
        let mut counts = GovernedCounts::default();
        let mut metered_billing = billing::empty_metered_summary();
        let mut matching_receipts = 0_u64;
        let mut receipts = Vec::new();

        // Validate every matching receipt before returning any counts. Only
        // the display projection is capped; older rows can still fail the read.
        while let Some(row) = rows.next()? {
            let (receipt, governed) = match report_receipt(row, &trusted) {
                Err(ReceiptStoreError::ReceiptTrust(error)) if !losses_only => {
                    return Err(error.in_signed_artifact().into())
                }
                Err(ReceiptStoreError::Conflict(_) | ReceiptStoreError::UntrustedInput(_))
                    if !losses_only =>
                {
                    return Err(ReceiptTrustError::UnverifiedReceiptInSignedArtifact {
                        receipt_id: row.get("stored_receipt_id")?,
                    }
                    .into())
                }
                result => result?,
            };
            let reconciliation_state =
                parse_settlement_reconciliation_state(&row.get::<_, String>(2)?)?;
            let financial = extract_financial_metadata(&receipt);
            let settlement_status = financial
                .as_ref()
                .map(|metadata| metadata.settlement_status.clone())
                .unwrap_or(SettlementStatus::NotApplicable);
            let action_required = settlement_reconciliation_action_required(
                settlement_status.clone(),
                reconciliation_state,
            );
            match settlement_status {
                SettlementStatus::Pending => settlements.pending_receipts += 1,
                SettlementStatus::Settled => settlements.settled_receipts += 1,
                SettlementStatus::Failed => settlements.failed_receipts += 1,
                SettlementStatus::NotApplicable => settlements.not_applicable_receipts += 1,
            }
            settlements.actionable_receipts += u64::from(action_required);
            settlements.reconciled_receipts +=
                u64::from(reconciliation_state == SettlementReconciliationState::Reconciled);
            matching_receipts += 1;

            let mut metered_reconciliation = None;
            if let Some(projection) = governed.as_ref() {
                counts.observe(&projection.strong);
                if let Some(metered) = projection.strong.metered_billing.as_ref() {
                    metered_reconciliation = Some(Self::observe_metered_receipt(
                        &snapshot,
                        &mut metered_billing,
                        &receipt,
                        metered,
                        parse_metered_billing_reconciliation_state(&row.get::<_, String>(3)?)?,
                    )?);
                }
            }
            if receipts.len() >= row_limit {
                continue;
            }
            let attribution = extract_receipt_attribution(&receipt);
            let lineage = if attribution.subject_key.is_none() || attribution.issuer_key.is_none() {
                Self::get_combined_lineage_on_connection(
                    &snapshot,
                    &receipt.capability_id,
                    &*capability_keys,
                )?
            } else {
                None
            };
            let budget_authority = receipt.financial_budget_authority_metadata();
            // report_receipt has already verified the signature and action hash.
            let authorized = receipt.is_allowed();
            let (governed, governed_transaction_diagnostics) = match governed {
                Some(projection) => (Some(projection.strong), projection.diagnostics),
                None => (None, None),
            };
            receipts.push(BehavioralFeedReceiptRow {
                receipt_id: receipt.id,
                timestamp: receipt.timestamp,
                capability_id: receipt.capability_id,
                subject_key: attribution.subject_key.or_else(|| {
                    lineage
                        .as_ref()
                        .map(|snapshot| snapshot.subject_key.clone())
                }),
                issuer_key: attribution
                    .issuer_key
                    .or_else(|| lineage.map(|snapshot| snapshot.issuer_key)),
                tool_server: receipt.tool_server,
                tool_name: receipt.tool_name,
                decision: receipt.decision,
                authorized,
                settlement_status,
                reconciliation_state,
                action_required,
                cost_charged: financial.as_ref().map(|metadata| metadata.cost_charged),
                attempted_cost: financial
                    .as_ref()
                    .and_then(|metadata| metadata.attempted_cost),
                currency: financial.map(|metadata| metadata.currency),
                budget_authority,
                governed,
                governed_transaction_diagnostics,
                metered_reconciliation,
            });
        }
        drop(rows);
        drop(stmt);
        snapshot.commit()?;
        Ok(BehavioralReceipts {
            settlements,
            governed_actions: BehavioralFeedGovernedActionSummary {
                governed_receipts: counts.governed_receipts,
                approval_receipts: counts.approval_receipts,
                approved_receipts: counts.approved_receipts,
                commerce_receipts: counts.commerce_receipts,
                max_amount_receipts: counts.max_amount_receipts,
            },
            metered_billing,
            selection: BehavioralFeedReceiptSelection {
                matching_receipts,
                receipts,
            },
        })
    }
}

struct BehavioralReceipts {
    settlements: BehavioralFeedSettlementSummary,
    governed_actions: BehavioralFeedGovernedActionSummary,
    metered_billing: BehavioralFeedMeteredBillingSummary,
    selection: BehavioralFeedReceiptSelection,
}
