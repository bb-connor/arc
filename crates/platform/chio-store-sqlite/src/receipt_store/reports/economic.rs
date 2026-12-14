// Economic receipt projection and completion-flow report queries.

use super::*;

impl SqliteReceiptStore {
    pub fn query_economic_receipt_projection_report(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<EconomicReceiptProjectionReport, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "economic receipt projection report",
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
        let row_limit = query.economic_limit_or_default();

        // One ordered cursor gives the count and the page the same snapshot.
        // Even after the page fills, validate both governed blocks before
        // deciding whether the row contributes to the economic count.
        let rows_sql = format!(
            r#"
            SELECT
                r.seq,
                r.raw_json,
                r.receipt_id,
                r.timestamp,
                r.capability_id,
                COALESCE(r.subject_key, cl.subject_key),
                r.tool_server,
                r.tool_name,
                COALESCE(sr.reconciliation_state, 'open'),
                sr.note,
                sr.updated_at,
                COALESCE(mbr.reconciliation_state, 'open'),
                mbr.note,
                mbr.updated_at,
                mbr.adapter_kind,
                mbr.evidence_id,
                mbr.observed_units,
                mbr.billed_cost_units,
                mbr.billed_cost_currency,
                mbr.evidence_sha256,
                mbr.recorded_at,
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN settlement_reconciliations sr ON r.receipt_id = sr.receipt_id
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
            ORDER BY r.timestamp DESC, r.seq DESC
        "#
        );

        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut stmt = connection.prepare(&rows_sql)?;
        let mut rows = stmt.query(params![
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
        let mut metered_receipts = 0_u64;
        let mut pending_settlement_receipts = 0_u64;
        let mut failed_settlement_receipts = 0_u64;
        let mut settlement_actionable_receipts = 0_u64;
        let mut metering_actionable_receipts = 0_u64;
        let mut metering_evidence_missing_receipts = 0_u64;
        let mut metering_financial_mismatch_receipts = 0_u64;

        // These counters count disjoint outcomes or subsets of one SQLite
        // receipt scan, bounded by the table's signed rowid domain.
        while let Some(row) = rows.next()? {
            let (receipt, projection) = report_receipt(row, &trusted)?;
            let governed = projection
                .ok_or_else(|| {
                    ReceiptStoreError::Canonical(
                        "invalid stored governed transaction metadata".into(),
                    )
                })?
                .strong;
            let Some(economic_authorization) = governed.economic_authorization else {
                continue;
            };
            let governed_metering = if economic_authorization.metering.is_some() {
                Some(governed.metered_billing.as_ref().ok_or_else(|| {
                    ReceiptStoreError::Canonical(
                        "stored economic metering is missing governed metered billing context"
                            .into(),
                    )
                })?)
            } else {
                None
            };
            matching_receipts = matching_receipts.saturating_add(1);
            // The remaining settlement and metering counters describe the
            // returned page, while matching_receipts covers the full result.
            if receipts.len() >= row_limit {
                continue;
            }
            let financial = extract_financial_metadata(&receipt);
            let settlement_reconciliation_state =
                parse_settlement_reconciliation_state(&row.get::<_, String>(8)?)?;
            let settlement = EconomicReceiptSettlementProjection {
                settlement_status: economic_authorization.settlement.settlement_status.clone(),
                reconciliation_state: settlement_reconciliation_state,
                action_required: settlement_reconciliation_action_required(
                    economic_authorization.settlement.settlement_status.clone(),
                    settlement_reconciliation_state,
                ),
                note: row.get(9)?,
                updated_at: row
                    .get::<_, Option<i64>>(10)?
                    .map(|value| u64::try_from(value.max(0)).unwrap_or_default()),
            };
            if settlement.settlement_status == SettlementStatus::Pending {
                pending_settlement_receipts = pending_settlement_receipts.saturating_add(1);
            }
            if settlement.settlement_status == SettlementStatus::Failed {
                failed_settlement_receipts = failed_settlement_receipts.saturating_add(1);
            }
            if settlement.action_required {
                settlement_actionable_receipts = settlement_actionable_receipts.saturating_add(1);
            }

            let metering = if let Some(governed_metering) = governed_metering {
                metered_receipts = metered_receipts.saturating_add(1);
                let evidence = metered_billing_evidence_record_from_columns(
                    row.get(14)?,
                    row.get(15)?,
                    row.get(16)?,
                    row.get(17)?,
                    row.get(18)?,
                    row.get(19)?,
                    row.get(20)?,
                );
                let reconciliation_state =
                    parse_metered_billing_reconciliation_state(&row.get::<_, String>(11)?)?;
                let analysis = analyze_metered_billing_reconciliation(
                    governed_metering,
                    financial.as_ref(),
                    evidence.as_ref(),
                    reconciliation_state,
                );
                if analysis.action_required {
                    metering_actionable_receipts = metering_actionable_receipts.saturating_add(1);
                }
                if analysis.evidence_missing {
                    metering_evidence_missing_receipts =
                        metering_evidence_missing_receipts.saturating_add(1);
                }
                if analysis.financial_mismatch {
                    metering_financial_mismatch_receipts =
                        metering_financial_mismatch_receipts.saturating_add(1);
                }
                Some(EconomicReceiptMeteringProjection {
                    reconciliation_state,
                    action_required: analysis.action_required,
                    evidence_missing: analysis.evidence_missing,
                    exceeds_quoted_units: analysis.exceeds_quoted_units,
                    exceeds_max_billed_units: analysis.exceeds_max_billed_units,
                    exceeds_quoted_cost: analysis.exceeds_quoted_cost,
                    financial_mismatch: analysis.financial_mismatch,
                    evidence,
                    note: row.get(12)?,
                    updated_at: row
                        .get::<_, Option<i64>>(13)?
                        .map(|value| u64::try_from(value.max(0)).unwrap_or_default()),
                })
            } else {
                None
            };

            receipts.push(EconomicReceiptProjectionRow {
                receipt_id: row.get(2)?,
                timestamp: u64::try_from(row.get::<_, i64>(3)?.max(0)).unwrap_or_default(),
                capability_id: row.get(4)?,
                subject_key: row.get(5)?,
                tool_server: row.get(6)?,
                tool_name: row.get(7)?,
                economic_authorization,
                budget_authority: receipt.financial_budget_authority_metadata(),
                settlement,
                metering,
            });
        }

        Ok(EconomicReceiptProjectionReport {
            summary: EconomicReceiptProjectionSummary {
                matching_receipts,
                returned_receipts: crate::integer::count(receipts.len()),
                metered_receipts,
                pending_settlement_receipts,
                failed_settlement_receipts,
                settlement_actionable_receipts,
                metering_actionable_receipts,
                metering_evidence_missing_receipts,
                metering_financial_mismatch_receipts,
                truncated: matching_receipts > crate::integer::count(receipts.len()),
            },
            receipts,
        })
    }

    pub fn query_economic_completion_flow_report(
        &self,
        query: &ExposureLedgerQuery,
        read_context: ReceiptReadContext,
    ) -> Result<EconomicCompletionFlowReport, ReceiptStoreError> {
        let normalized = query.normalized();
        if let Err(message) = normalized.validate() {
            return Err(ReceiptStoreError::Conflict(message));
        }

        let economic_receipts =
            self.query_economic_receipt_projection_report(&OperatorReportQuery {
                capability_id: normalized.capability_id.clone(),
                agent_subject: normalized.agent_subject.clone(),
                tool_server: normalized.tool_server.clone(),
                tool_name: normalized.tool_name.clone(),
                since: normalized.since,
                until: normalized.until,
                economic_limit: normalized.receipt_limit,
                read_context: Some(read_context),
                ..OperatorReportQuery::default()
            })?;
        let underwriting_decisions =
            self.query_underwriting_decisions(&UnderwritingDecisionQuery {
                decision_id: None,
                capability_id: normalized.capability_id.clone(),
                agent_subject: normalized.agent_subject.clone(),
                tool_server: normalized.tool_server.clone(),
                tool_name: normalized.tool_name.clone(),
                outcome: None,
                lifecycle_state: None,
                appeal_status: None,
                limit: normalized.decision_limit,
            })?;
        let credit_facilities = self.query_credit_facilities(&CreditFacilityListQuery {
            facility_id: None,
            capability_id: normalized.capability_id.clone(),
            agent_subject: normalized.agent_subject.clone(),
            tool_server: normalized.tool_server.clone(),
            tool_name: normalized.tool_name.clone(),
            disposition: None,
            lifecycle_state: None,
            limit: normalized.decision_limit,
        })?;
        let credit_bonds = self.query_credit_bonds(&CreditBondListQuery {
            bond_id: None,
            facility_id: None,
            capability_id: normalized.capability_id.clone(),
            agent_subject: normalized.agent_subject.clone(),
            tool_server: normalized.tool_server.clone(),
            tool_name: normalized.tool_name.clone(),
            disposition: None,
            lifecycle_state: None,
            limit: normalized.decision_limit,
        })?;

        let latest_underwriting = underwriting_decisions
            .decisions
            .iter()
            .find(|row| row.lifecycle_state == UnderwritingDecisionLifecycleState::Active)
            .or_else(|| underwriting_decisions.decisions.first());
        let latest_credit_facility = credit_facilities
            .facilities
            .iter()
            .find(|row| row.lifecycle_state == CreditFacilityLifecycleState::Active)
            .or_else(|| credit_facilities.facilities.first());
        let latest_credit_bond = credit_bonds
            .bonds
            .iter()
            .find(|row| row.lifecycle_state == CreditBondLifecycleState::Active)
            .or_else(|| credit_bonds.bonds.first());

        Ok(EconomicCompletionFlowReport {
            schema: ECONOMIC_COMPLETION_FLOW_SCHEMA.to_string(),
            generated_at: unix_now(&self.clock)?,
            filters: normalized,
            summary: EconomicCompletionFlowSummary {
                matching_receipts: economic_receipts.summary.matching_receipts,
                returned_receipts: economic_receipts.summary.returned_receipts,
                matching_underwriting_decisions: underwriting_decisions.summary.matching_decisions,
                returned_underwriting_decisions: underwriting_decisions.summary.returned_decisions,
                matching_credit_facilities: credit_facilities.summary.matching_facilities,
                returned_credit_facilities: credit_facilities.summary.returned_facilities,
                matching_credit_bonds: credit_bonds.summary.matching_bonds,
                returned_credit_bonds: credit_bonds.summary.returned_bonds,
                pending_settlement_receipts: economic_receipts.summary.pending_settlement_receipts,
                failed_settlement_receipts: economic_receipts.summary.failed_settlement_receipts,
                metering_actionable_receipts: economic_receipts
                    .summary
                    .metering_actionable_receipts,
                latest_underwriting_decision_id: latest_underwriting
                    .map(|row| row.decision.body.decision_id.clone()),
                latest_underwriting_outcome: latest_underwriting
                    .map(|row| row.decision.body.evaluation.outcome),
                latest_credit_facility_id: latest_credit_facility
                    .map(|row| row.facility.body.facility_id.clone()),
                latest_credit_facility_disposition: latest_credit_facility
                    .map(|row| row.facility.body.report.disposition),
                latest_credit_bond_id: latest_credit_bond.map(|row| row.bond.body.bond_id.clone()),
                latest_credit_bond_disposition: latest_credit_bond
                    .map(|row| row.bond.body.report.disposition),
            },
            economic_receipts,
            underwriting_decisions,
            credit_facilities,
            credit_bonds,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt_store::reports::governed_population_tests::{metered_metadata, population};
    use serde_json::{json, Value};

    fn query() -> OperatorReportQuery {
        OperatorReportQuery {
            capability_id: Some("cap-report".into()),
            tool_server: Some("server".into()),
            tool_name: Some("tool".into()),
            economic_limit: Some(1),
            read_context: Some(ReceiptReadContext::local_operator_admin_all()),
            ..OperatorReportQuery::default()
        }
    }

    fn economic_metadata() -> Result<Value, Box<dyn std::error::Error>> {
        let mut metadata = metered_metadata();
        let transaction = metadata
            .get_mut("governed_transaction")
            .and_then(Value::as_object_mut)
            .ok_or("missing metered transaction fixture")?;
        transaction.insert(
            "economic_authorization".into(),
            json!({
                "version": "v1",
                "economic_mode": "metered_hold_capture",
                "payer": {"party_id": "agent", "funding_source_ref": "hold"},
                "merchant": {"merchant_id": "server"},
                "payee": {"beneficiary_id": "server", "settlement_destination_ref": "destination"},
                "rail": {"kind": "metered_billing", "asset": "USD"},
                "amount_bounds": {
                    "approved_max": {"units": 500, "currency": "USD"},
                    "settlement_cap": {"units": 450, "currency": "USD"}
                },
                "metering": {"provider": "meterco", "meter_profile_hash": "meter-profile"},
                "budget": {
                    "grant_index": 0, "cost_charged": 400, "currency": "USD",
                    "budget_remaining": 600, "budget_total": 1000,
                    "delegation_depth": 0, "root_budget_holder": "agent"
                },
                "settlement": {"settlement_status": "pending"}
            }),
        );
        Ok(metadata)
    }

    #[test]
    fn economic_report_validates_governed_rows_beyond_the_page_within_filters(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut older = economic_metadata()?;
        *older
            .pointer_mut("/governed_transaction/approval")
            .ok_or("missing approval")? = Value::Null;
        let (_dir, store) = population(older, economic_metadata()?)?;
        let mut query = query();
        assert!(matches!(
            store.query_economic_receipt_projection_report(&query),
            Err(ReceiptStoreError::Canonical(message))
                if message == "invalid stored governed transaction metadata"
        ));

        query.since = Some(2_000);
        let report = store.query_economic_receipt_projection_report(&query)?;
        assert_eq!(report.summary.matching_receipts, 1);
        assert_eq!(report.receipts.first().map(|r| r.timestamp), Some(2_000));
        assert!(!report.summary.truncated);
        query.read_context = Some(ReceiptReadContext::authenticated_tenant("tenant"));
        assert!(matches!(
            store.query_economic_receipt_projection_report(&query),
            Err(ReceiptStoreError::ReadBoundary(_))
        ));
        Ok(())
    }

    #[test]
    fn economic_report_refuses_invalid_shapes_and_unlinked_metering_before_capping(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut null_envelope = economic_metadata()?;
        *null_envelope
            .pointer_mut("/governed_transaction/economic_authorization")
            .ok_or("missing envelope")? = Value::Null;
        let mut unlinked = economic_metadata()?;
        unlinked
            .get_mut("governed_transaction")
            .and_then(Value::as_object_mut)
            .and_then(|transaction| transaction.remove("metered_billing"))
            .ok_or("missing metered billing")?;
        for (older, expected) in [
            (
                null_envelope,
                "invalid stored governed transaction metadata",
            ),
            (
                json!({"governed_transaction_diagnostics": {"private": "never echo"}}),
                "invalid stored governed transaction diagnostics",
            ),
            (
                unlinked,
                "stored economic metering is missing governed metered billing context",
            ),
        ] {
            let (_dir, store) = population(older, economic_metadata()?)?;
            assert!(matches!(
                store.query_economic_receipt_projection_report(&query()),
                Err(ReceiptStoreError::Canonical(message)) if message == expected
            ));
        }
        Ok(())
    }

    #[test]
    fn economic_report_counts_all_envelopes_but_only_returned_page_statuses(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, store) = population(economic_metadata()?, economic_metadata()?)?;
        let report = store.query_economic_receipt_projection_report(&query())?;
        assert_eq!(report.summary.matching_receipts, 2);
        assert_eq!(report.summary.returned_receipts, 1);
        assert_eq!(report.summary.pending_settlement_receipts, 1);
        assert_eq!(report.summary.metered_receipts, 1);
        assert_eq!(report.summary.metering_evidence_missing_receipts, 1);
        assert_eq!(report.receipts.first().map(|r| r.timestamp), Some(2_000));
        assert!(report.summary.truncated);

        let (_dir, store) = population(economic_metadata()?, metered_metadata())?;
        let report = store.query_economic_receipt_projection_report(&query())?;
        assert_eq!(report.summary.matching_receipts, 1);
        assert_eq!(report.receipts.first().map(|r| r.timestamp), Some(1_000));
        assert!(!report.summary.truncated);
        Ok(())
    }
}
