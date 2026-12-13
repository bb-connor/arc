use super::*;
use chio_core::canonical::JsonObject;
use chio_core::capability::governance::GovernedProvenanceEvidenceClass;
use chio_core::receipt::metadata::GOVERNED_TRANSACTION_METADATA_KEY;
use chio_kernel::operator_report::GovernedTransactionDiagnostics;
use serde::Deserialize;
use serde_json::Value;

pub(crate) fn parse_settlement_status(value: &str) -> Result<SettlementStatus, ReceiptStoreError> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(ReceiptStoreError::from)
}

pub(crate) fn settlement_reconciliation_action_required(
    settlement_status: SettlementStatus,
    reconciliation_state: SettlementReconciliationState,
) -> bool {
    matches!(
        settlement_status,
        SettlementStatus::Pending | SettlementStatus::Failed
    ) && !matches!(
        reconciliation_state,
        SettlementReconciliationState::Reconciled | SettlementReconciliationState::Ignored
    )
}

pub(crate) fn metered_billing_evidence_record_from_columns(
    adapter_kind: Option<String>,
    evidence_id: Option<String>,
    observed_units: Option<i64>,
    billed_cost_units: Option<i64>,
    billed_cost_currency: Option<String>,
    evidence_sha256: Option<String>,
    recorded_at: Option<i64>,
) -> Option<MeteredBillingEvidenceRecord> {
    let (
        Some(adapter_kind),
        Some(evidence_id),
        Some(observed_units),
        Some(billed_cost_units),
        Some(billed_cost_currency),
        Some(recorded_at),
    ) = (
        adapter_kind,
        evidence_id,
        observed_units,
        billed_cost_units,
        billed_cost_currency,
        recorded_at,
    )
    else {
        return None;
    };

    Some(MeteredBillingEvidenceRecord {
        usage_evidence: chio_core::receipt::governance::MeteredUsageEvidenceReceiptMetadata {
            evidence_kind: adapter_kind,
            evidence_id,
            observed_units: u64::try_from(observed_units.max(0)).unwrap_or_default(),
            evidence_sha256,
        },
        billed_cost: chio_core::capability::scope::MonetaryAmount {
            units: u64::try_from(billed_cost_units.max(0)).unwrap_or_default(),
            currency: billed_cost_currency,
        },
        recorded_at: u64::try_from(recorded_at.max(0)).unwrap_or_default(),
    })
}

pub(crate) struct MeteredBillingReconciliationAnalysis {
    pub(crate) evidence_missing: bool,
    pub(crate) exceeds_quoted_units: bool,
    pub(crate) exceeds_max_billed_units: bool,
    pub(crate) exceeds_quoted_cost: bool,
    pub(crate) financial_mismatch: bool,
    pub(crate) action_required: bool,
}

pub(crate) fn analyze_metered_billing_reconciliation(
    metered: &chio_core::receipt::governance::MeteredBillingReceiptMetadata,
    financial: Option<&FinancialReceiptMetadata>,
    evidence: Option<&MeteredBillingEvidenceRecord>,
    reconciliation_state: MeteredBillingReconciliationState,
) -> MeteredBillingReconciliationAnalysis {
    let evidence_missing = evidence.is_none();
    let exceeds_quoted_units = evidence
        .is_some_and(|record| record.usage_evidence.observed_units > metered.quote.quoted_units);
    let exceeds_max_billed_units = evidence.is_some_and(|record| {
        metered
            .max_billed_units
            .is_some_and(|max_units| record.usage_evidence.observed_units > max_units)
    });
    let exceeds_quoted_cost = evidence.is_some_and(|record| {
        record.billed_cost.currency != metered.quote.quoted_cost.currency
            || record.billed_cost.units > metered.quote.quoted_cost.units
    });
    let financial_mismatch = evidence.is_some_and(|record| {
        financial.is_some_and(|financial| {
            record.billed_cost.currency != financial.currency
                || record.billed_cost.units != financial.cost_charged
        })
    });
    let action_required = (evidence_missing
        || exceeds_quoted_units
        || exceeds_max_billed_units
        || exceeds_quoted_cost
        || financial_mismatch)
        && !matches!(
            reconciliation_state,
            MeteredBillingReconciliationState::Reconciled
                | MeteredBillingReconciliationState::Ignored
        );

    MeteredBillingReconciliationAnalysis {
        evidence_missing,
        exceeds_quoted_units,
        exceeds_max_billed_units,
        exceeds_quoted_cost,
        financial_mismatch,
        action_required,
    }
}

#[derive(Default)]
pub(crate) struct RootAggregate {
    pub(crate) receipt_count: u64,
    pub(crate) total_cost_charged: u64,
    pub(crate) total_attempted_cost: u64,
    pub(crate) max_delegation_depth: u64,
    pub(crate) leaf_subjects: BTreeSet<String>,
}

#[derive(Default)]
pub(crate) struct LeafAggregate {
    pub(crate) receipt_count: u64,
    pub(crate) total_cost_charged: u64,
    pub(crate) total_attempted_cost: u64,
    pub(crate) max_delegation_depth: u64,
}

#[derive(Default)]
pub(crate) struct ReceiptAttributionColumns {
    pub(crate) subject_key: Option<String>,
    pub(crate) issuer_key: Option<String>,
    pub(crate) grant_index: Option<u32>,
}

pub(crate) fn extract_receipt_attribution(receipt: &ChioReceipt) -> ReceiptAttributionColumns {
    let Some(metadata) = receipt.metadata.as_ref() else {
        return ReceiptAttributionColumns::default();
    };

    let attribution = metadata
        .get("attribution")
        .cloned()
        .and_then(|value| serde_json::from_value::<ReceiptAttributionMetadata>(value).ok());
    let grant_index = attribution
        .as_ref()
        .and_then(|value| value.grant_index)
        .or_else(|| {
            metadata
                .get("financial")
                .and_then(|value| value.get("grant_index"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
        });

    ReceiptAttributionColumns {
        subject_key: attribution.as_ref().map(|value| value.subject_key.clone()),
        issuer_key: attribution.as_ref().map(|value| value.issuer_key.clone()),
        grant_index,
    }
}

pub(crate) fn extract_financial_metadata(
    receipt: &ChioReceipt,
) -> Option<FinancialReceiptMetadata> {
    receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("financial"))
        .cloned()
        .and_then(|value| serde_json::from_value::<FinancialReceiptMetadata>(value).ok())
}

pub(crate) struct StoredGovernedTransaction {
    pub(crate) transaction: GovernedTransactionReceiptMetadata,
    pub(crate) diagnostics: Option<GovernedTransactionDiagnostics>,
}

fn invalid_governed_metadata() -> ReceiptStoreError {
    ReceiptStoreError::Canonical("invalid stored governed transaction metadata".into())
}

fn invalid_governed_diagnostics() -> ReceiptStoreError {
    ReceiptStoreError::Canonical("invalid stored governed transaction diagnostics".into())
}

fn extract_governed_transaction_diagnostics(
    value: &Value,
) -> Result<GovernedTransactionDiagnostics, ReceiptStoreError> {
    let JsonObject(diagnostics) = JsonObject::<GovernedTransactionDiagnostics>::deserialize(value)
        .map_err(|_| invalid_governed_diagnostics())?;
    // Diagnostics carry assertions only. They must never upgrade a sender binding.
    if value.get("assertedCallChain").is_some()
        && diagnostics
            .asserted_call_chain
            .as_ref()
            .is_none_or(|chain| chain.evidence_class != GovernedProvenanceEvidenceClass::Asserted)
    {
        return Err(invalid_governed_diagnostics());
    }
    if value.as_object().is_some_and(|object| {
        object
            .keys()
            .any(|key| !matches!(key.as_str(), "assertedCallChain" | "lineageReferences"))
    }) {
        return Err(invalid_governed_diagnostics());
    }
    if let Some(references) = value.get("lineageReferences") {
        let references = references
            .as_object()
            .ok_or_else(invalid_governed_diagnostics)?;
        if references.iter().any(|(key, value)| {
            !matches!(
                key.as_str(),
                "sessionAnchorId" | "requestLineageId" | "receiptLineageStatementId"
            ) || value.as_str().is_none_or(|id| id.trim().is_empty())
        }) {
            return Err(invalid_governed_diagnostics());
        }
    }
    Ok(diagnostics)
}

/// Decode both blocks before any projection, including callers that only need
/// the transaction. A missing block is distinct from a failed typed decode.
pub(crate) fn extract_governed_transaction_metadata(
    metadata: Option<&Value>,
) -> Result<Option<StoredGovernedTransaction>, ReceiptStoreError> {
    let Some(metadata) = metadata else {
        return Ok(None);
    };
    let metadata = metadata.as_object().ok_or_else(invalid_governed_metadata)?;
    let diagnostics = metadata
        .get("governed_transaction_diagnostics")
        .map(extract_governed_transaction_diagnostics)
        .transpose()?;
    let Some(value) = metadata.get(GOVERNED_TRANSACTION_METADATA_KEY) else {
        if diagnostics.is_some() {
            return Err(invalid_governed_diagnostics());
        }
        return Ok(None);
    };
    // SQL projections distinguish an absent key from null and require object
    // evidence. Serde alone may map null to None or accept a positional struct.
    // Never let a report count evidence that its typed view would discard.
    for (key, field) in value.as_object().ok_or_else(invalid_governed_metadata)? {
        match key.as_str() {
            "intent_id" | "intent_hash" | "purpose" | "server_id" | "tool_name" => {}
            "max_amount"
            | "commerce"
            | "metered_billing"
            | "approval"
            | "runtime_assurance"
            | "call_chain"
            | "autonomy"
            | "economic_authorization"
                if field.is_object() => {}
            _ => return Err(invalid_governed_metadata()),
        }
    }
    let JsonObject(transaction) =
        JsonObject::<GovernedTransactionReceiptMetadata>::deserialize(value)
            .map_err(|_| invalid_governed_metadata())?;
    if let (Some(chain), Some(asserted)) = (
        transaction.call_chain.as_ref(),
        diagnostics
            .as_ref()
            .and_then(|d| d.asserted_call_chain.as_ref()),
    ) {
        if chain.evidence_class == GovernedProvenanceEvidenceClass::Asserted && chain != asserted {
            return Err(invalid_governed_diagnostics());
        }
    }
    Ok(Some(StoredGovernedTransaction {
        transaction,
        diagnostics,
    }))
}

pub(crate) fn authorization_details_from_governed_metadata(
    governed: &GovernedTransactionReceiptMetadata,
) -> Vec<GovernedAuthorizationDetail> {
    let mut details = vec![GovernedAuthorizationDetail {
        detail_type: CHIO_OAUTH_AUTHORIZATION_TOOL_DETAIL_TYPE.to_string(),
        locations: vec![governed.server_id.clone()],
        actions: vec![governed.tool_name.clone()],
        purpose: Some(governed.purpose.clone()),
        max_amount: governed.max_amount.clone(),
        commerce: None,
        metered_billing: None,
    }];

    if let Some(commerce) = governed.commerce.as_ref() {
        details.push(GovernedAuthorizationDetail {
            detail_type: CHIO_OAUTH_AUTHORIZATION_COMMERCE_DETAIL_TYPE.to_string(),
            locations: Vec::new(),
            actions: Vec::new(),
            purpose: None,
            max_amount: governed.max_amount.clone(),
            commerce: Some(GovernedAuthorizationCommerceDetail {
                seller: commerce.seller.clone(),
                shared_payment_token_id: commerce.shared_payment_token_id.clone(),
            }),
            metered_billing: None,
        });
    }

    if let Some(metered) = governed.metered_billing.as_ref() {
        details.push(GovernedAuthorizationDetail {
            detail_type: CHIO_OAUTH_AUTHORIZATION_METERED_BILLING_DETAIL_TYPE.to_string(),
            locations: Vec::new(),
            actions: Vec::new(),
            purpose: None,
            max_amount: None,
            commerce: None,
            metered_billing: Some(GovernedAuthorizationMeteredBillingDetail {
                settlement_mode: metered.settlement_mode,
                provider: metered.quote.provider.clone(),
                quote_id: metered.quote.quote_id.clone(),
                billing_unit: metered.quote.billing_unit.clone(),
                quoted_units: metered.quote.quoted_units,
                quoted_cost: metered.quote.quoted_cost.clone(),
                max_billed_units: metered.max_billed_units,
            }),
        });
    }

    details
}

pub(crate) fn authorization_transaction_context_from_governed_metadata(
    governed: &GovernedTransactionReceiptMetadata,
) -> GovernedAuthorizationTransactionContext {
    GovernedAuthorizationTransactionContext {
        intent_id: governed.intent_id.clone(),
        intent_hash: governed.intent_hash.clone(),
        approval_token_id: governed
            .approval
            .as_ref()
            .map(|value| value.token_id.clone()),
        approval_approved: governed.approval.as_ref().map(|value| value.approved),
        approver_key: governed
            .approval
            .as_ref()
            .map(|value| value.approver_key.clone()),
        runtime_assurance_tier: governed.runtime_assurance.as_ref().map(|value| value.tier),
        runtime_assurance_schema: governed
            .runtime_assurance
            .as_ref()
            .map(|value| value.schema.clone()),
        runtime_assurance_verifier_family: governed
            .runtime_assurance
            .as_ref()
            .and_then(|value| value.verifier_family),
        runtime_assurance_verifier: governed
            .runtime_assurance
            .as_ref()
            .map(|value| value.verifier.clone()),
        runtime_assurance_evidence_sha256: governed
            .runtime_assurance
            .as_ref()
            .map(|value| value.evidence_sha256.clone()),
        call_chain: governed.call_chain.clone(),
        identity_assertion: None,
    }
}

#[cfg(test)]
mod governed_evidence_shapes {
    use super::*;
    use serde_json::json;

    fn with_evidence(name: &str, evidence: Value) -> Value {
        json!({"governed_transaction": {
            "intent_id": "i", "intent_hash": "h", "purpose": "audit",
            "server_id": "s", "tool_name": "t", (name): evidence
        }})
    }

    #[test]
    fn present_evidence_blocks_require_objects() {
        for name in [
            "approval",
            "metered_billing",
            "economic_authorization",
            "max_amount",
            "commerce",
            "call_chain",
            "autonomy",
            "runtime_assurance",
        ] {
            for evidence in [Value::Null, json!([]), json!("untrusted text")] {
                let stored = with_evidence(name, evidence);
                assert!(
                    matches!(
                        extract_governed_transaction_metadata(Some(&stored)),
                        Err(ReceiptStoreError::Canonical(reason))
                            if reason == "invalid stored governed transaction metadata"
                    ),
                    "expected refusal for {name}"
                );
            }
        }
    }

    #[test]
    fn approval_projection_requires_named_fields() -> Result<(), ReceiptStoreError> {
        let key = "a".repeat(64);
        let named = with_evidence(
            "approval",
            json!({
                "token_id": "token", "approver_key": key, "approved": false
            }),
        );
        let approval = extract_governed_transaction_metadata(Some(&named))?
            .and_then(|stored| stored.transaction.approval)
            .ok_or_else(|| ReceiptStoreError::Canonical("missing approval".into()))?;
        assert!(!approval.approved);
        assert_eq!(approval.approver_key, key);
        assert_eq!(approval.token_id, "token");
        let positional = with_evidence("approval", json!(["token", key, null, false]));
        assert!(matches!(
            extract_governed_transaction_metadata(Some(&positional)),
            Err(ReceiptStoreError::Canonical(_))
        ));
        Ok(())
    }
}
