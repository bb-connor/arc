use super::*;

use chio_core::capability::governance::GovernedProvenanceEvidenceClass;
use chio_core::receipt::evidence::EvidenceLineageReferences;
use chio_core::receipt::evidence::ReceiptReadBoundary;
use chio_kernel::operator_report::GovernedTransactionDiagnostics;
use chio_kernel::receipt_query::ReceiptReadContext;

// Report generation for `SqliteReceiptStore`. The shared governed-transaction
// projection helpers live here; each report family lives in its own submodule
// under `reports/`, contributing methods to `impl SqliteReceiptStore`. The
// submodules reach these helpers and the receipt_store-scope imports through
// `use super::*`, mirroring the `support/` submodule tree.
#[path = "reports/analytics.rs"]
mod analytics;
#[path = "reports/authorization.rs"]
mod authorization;
#[path = "reports/behavioral.rs"]
mod behavioral;
#[path = "reports/billing.rs"]
mod billing;
#[path = "reports/compliance.rs"]
mod compliance;
#[path = "reports/cost_attribution.rs"]
mod cost_attribution;
#[path = "reports/economic.rs"]
mod economic;
#[cfg(test)]
#[path = "reports/governed_population_tests.rs"]
mod governed_population_tests;
#[path = "reports/read_boundary.rs"]
pub(crate) mod read_boundary;
#[path = "reports/reconciliation.rs"]
mod reconciliation;
#[path = "reports/settlement.rs"]
mod settlement;
#[path = "reports/shared_evidence.rs"]
mod shared_evidence;

/// Reported money is exact. Clamping would publish a successful undercount.
pub(super) fn checked_report_sum(
    total: u64,
    amount: u64,
    field: &str,
) -> Result<u64, ReceiptStoreError> {
    total.checked_add(amount).ok_or_else(|| {
        ReceiptStoreError::ReadBoundary(format!("{field} exceeds the reportable u64 range"))
    })
}

#[derive(Debug, Clone)]
struct GovernedTransactionProjection {
    strong: GovernedTransactionReceiptMetadata,
    diagnostics: Option<GovernedTransactionDiagnostics>,
}

/// Read one signed source row at a time. These queries select seq and raw_json
/// first, and apply their output limits only after validation and accounting.
fn report_receipt(
    row: &rusqlite::Row<'_>,
) -> Result<(ChioReceipt, Option<GovernedTransactionProjection>), ReceiptStoreError> {
    let seq = sqlite_positive_u64(row.get(0)?, "report receipt sequence")?;
    let raw = row.get_ref(1)?.as_str().map_err(|_| {
        ReceiptStoreError::Conflict("report receipt payload is not UTF-8 text".into())
    })?;
    if crate::integer::count(raw.len()) > read_boundary::ReportReadLimits::default().row_bytes {
        return Err(ReceiptStoreError::ReadBoundary(
            "report receipt exceeds the raw record byte limit".into(),
        ));
    }
    let receipt = decode_verified_chio_receipt(raw, "persisted tool receipt", Some(seq))?;
    if row.get_ref("stored_receipt_id")?.as_str().ok() != Some(receipt.id.as_str()) {
        return Err(ReceiptStoreError::Conflict(
            "report receipt ID disagrees with signed row".into(),
        ));
    }
    let governed = extract_governed_transaction_metadata(receipt.metadata.as_ref())?
        .map(sanitize_governed_transaction_projection);
    Ok((receipt, governed))
}

/// Both reports count approval and spend fields from the same validated
/// projection. Each input row contributes at most once to each counter.
#[derive(Default)]
struct GovernedCounts {
    governed_receipts: u64,
    approval_receipts: u64,
    approved_receipts: u64,
    commerce_receipts: u64,
    max_amount_receipts: u64,
}

impl GovernedCounts {
    fn observe(&mut self, transaction: &GovernedTransactionReceiptMetadata) {
        self.governed_receipts += 1;
        if let Some(approval) = &transaction.approval {
            self.approval_receipts += 1;
            self.approved_receipts += u64::from(approval.approved);
        }
        self.commerce_receipts += u64::from(transaction.commerce.is_some());
        self.max_amount_receipts += u64::from(transaction.max_amount.is_some());
    }
}

#[derive(Debug, Clone, Default)]
struct PersistedLineageReferences {
    statement_id: Option<String>,
    session_anchor_id: Option<String>,
}

fn sanitize_governed_transaction_projection(
    stored: StoredGovernedTransaction,
) -> GovernedTransactionProjection {
    let mut strong = stored.transaction;
    let mut diagnostics = stored.diagnostics.unwrap_or_default();

    if let Some(call_chain) = strong
        .call_chain
        .clone()
        .filter(|call_chain| call_chain.evidence_class == GovernedProvenanceEvidenceClass::Asserted)
    {
        strong.call_chain = None;
        if diagnostics.asserted_call_chain.is_none() {
            diagnostics.asserted_call_chain = Some(call_chain);
        }
    }

    if diagnostics.lineage_references.session_anchor_id.is_none() {
        diagnostics.lineage_references.session_anchor_id = strong
            .call_chain
            .as_ref()
            .and_then(|call_chain| call_chain.session_anchor_id.clone())
            .or_else(|| {
                diagnostics
                    .asserted_call_chain
                    .as_ref()
                    .and_then(|call_chain| call_chain.session_anchor_id.clone())
            });
    }
    if diagnostics
        .lineage_references
        .receipt_lineage_statement_id
        .is_none()
    {
        diagnostics.lineage_references.receipt_lineage_statement_id = strong
            .call_chain
            .as_ref()
            .and_then(|call_chain| call_chain.receipt_lineage_statement_id.clone())
            .or_else(|| {
                diagnostics
                    .asserted_call_chain
                    .as_ref()
                    .and_then(|call_chain| call_chain.receipt_lineage_statement_id.clone())
            });
    }

    GovernedTransactionProjection {
        strong,
        diagnostics: (!diagnostics.is_empty()).then_some(diagnostics),
    }
}

fn apply_persisted_lineage_references(
    projection: &mut GovernedTransactionProjection,
    persisted: &PersistedLineageReferences,
) {
    if persisted.statement_id.is_none() && persisted.session_anchor_id.is_none() {
        return;
    }

    if let Some(call_chain) = projection.strong.call_chain.as_mut() {
        if call_chain.session_anchor_id.is_none() {
            call_chain.session_anchor_id = persisted.session_anchor_id.clone();
        }
        if call_chain.receipt_lineage_statement_id.is_none() {
            call_chain.receipt_lineage_statement_id = persisted.statement_id.clone();
        }
    }

    let diagnostics = projection
        .diagnostics
        .get_or_insert_with(GovernedTransactionDiagnostics::default);
    if let Some(call_chain) = diagnostics.asserted_call_chain.as_mut() {
        if call_chain.session_anchor_id.is_none() {
            call_chain.session_anchor_id = persisted.session_anchor_id.clone();
        }
        if call_chain.receipt_lineage_statement_id.is_none() {
            call_chain.receipt_lineage_statement_id = persisted.statement_id.clone();
        }
    }
    if diagnostics.lineage_references.session_anchor_id.is_none() {
        diagnostics.lineage_references.session_anchor_id = persisted.session_anchor_id.clone();
    }
    if diagnostics
        .lineage_references
        .receipt_lineage_statement_id
        .is_none()
    {
        diagnostics.lineage_references.receipt_lineage_statement_id =
            persisted.statement_id.clone();
    }
    if diagnostics.is_empty() {
        projection.diagnostics = None;
    }
}

fn call_chain_evidence_class(
    projection: &GovernedTransactionProjection,
) -> Option<GovernedProvenanceEvidenceClass> {
    projection
        .strong
        .call_chain
        .as_ref()
        .map(|call_chain| call_chain.evidence_class)
        .or_else(|| {
            projection
                .diagnostics
                .as_ref()
                .and_then(|diagnostics| diagnostics.asserted_call_chain.as_ref())
                .map(|call_chain| call_chain.evidence_class)
        })
}

fn lineage_references_from_projection(
    projection: &GovernedTransactionProjection,
) -> Option<&EvidenceLineageReferences> {
    projection
        .diagnostics
        .as_ref()
        .map(|diagnostics| &diagnostics.lineage_references)
        .filter(|references| !references.is_empty())
}

fn authorization_transaction_context_from_projection(
    projection: &GovernedTransactionProjection,
) -> chio_kernel::operator_report::GovernedAuthorizationTransactionContext {
    let mut transaction_context =
        authorization_transaction_context_from_governed_metadata(&projection.strong);
    if transaction_context.call_chain.is_none() {
        transaction_context.call_chain = projection
            .diagnostics
            .as_ref()
            .and_then(|diagnostics| diagnostics.asserted_call_chain.clone());
    }
    transaction_context
}

fn require_admin_receipt_read_context(
    context: Option<&ReceiptReadContext>,
    surface: &str,
) -> Result<(), ReceiptStoreError> {
    match context.map(ReceiptReadContext::boundary) {
        Some(ReceiptReadBoundary::AdminAll) => Ok(()),
        Some(ReceiptReadBoundary::TenantScoped { .. }) => Err(ReceiptStoreError::ReadBoundary(format!(
            "{surface} requires admin receipt read authority until tenant-scoped report filtering is implemented"
        ))),
        None => Err(ReceiptStoreError::ReadBoundary(format!(
            "{surface} requires an explicit receipt read context"
        ))),
    }
}

#[cfg(test)]
mod governed_metadata_tests {
    use super::{
        authorization_transaction_context_from_projection, extract_governed_transaction_metadata,
        sanitize_governed_transaction_projection, GovernedProvenanceEvidenceClass,
        ReceiptStoreError,
    };
    use serde_json::{json, Value};

    const INVALID_TRANSACTION: &str = "invalid stored governed transaction metadata";
    const INVALID_DIAGNOSTICS: &str = "invalid stored governed transaction diagnostics";

    fn transaction() -> Value {
        json!({
            "intent_id": "intent",
            "intent_hash": "hash",
            "purpose": "audit",
            "server_id": "server",
            "tool_name": "tool"
        })
    }

    fn chain(class: &str, sources: &[&str]) -> Value {
        json!({
            "chainId": "chain",
            "parentRequestId": "parent",
            "originSubject": "origin",
            "delegatorSubject": "delegator",
            "evidenceClass": class,
            "evidenceSources": sources
        })
    }

    fn with_chain(chain: &Value) -> Value {
        let mut transaction = transaction();
        transaction["call_chain"] = chain.clone();
        transaction
    }

    fn assert_refused(stored: Value, expected: &str) {
        let original = stored.clone();
        assert!(matches!(
            extract_governed_transaction_metadata(Some(&stored)),
            Err(ReceiptStoreError::Canonical(message)) if message == expected
        ));
        assert_eq!(stored, original);
    }

    #[test]
    fn stored_governed_metadata_distinguishes_absence_from_corruption(
    ) -> Result<(), ReceiptStoreError> {
        assert!(extract_governed_transaction_metadata(None)?.is_none());
        assert!(extract_governed_transaction_metadata(Some(&json!({"other": 1})))?.is_none());
        let stored = json!({"governed_transaction": transaction()});
        let governed = extract_governed_transaction_metadata(Some(&stored))?
            .ok_or_else(|| ReceiptStoreError::Canonical("missing positive control".into()))?;
        assert_eq!(governed.transaction.intent_id, "intent");
        assert!(governed.diagnostics.is_none());

        for value in [Value::Null, json!("private-value"), json!(42), json!([])] {
            assert_refused(json!({"governed_transaction": value}), INVALID_TRANSACTION);
            assert_refused(
                json!({
                    "governed_transaction": transaction(),
                    "governed_transaction_diagnostics": value
                }),
                INVALID_DIAGNOSTICS,
            );
        }
        assert_refused(json!({"governed_transaction": {}}), INVALID_TRANSACTION);
        let mut wrong_field = transaction();
        wrong_field["callChain"] = chain("asserted", &["upstream_delegator_proof"]);
        assert_refused(
            json!({"governed_transaction": wrong_field}),
            INVALID_TRANSACTION,
        );
        assert_refused(
            json!({"governed_transaction": with_chain(&Value::Null)}),
            INVALID_TRANSACTION,
        );
        assert_refused(
            json!({"governed_transaction_diagnostics": {}}),
            INVALID_DIAGNOSTICS,
        );
        Ok(())
    }

    #[test]
    fn stored_governed_lineage_keeps_local_and_asserted_evidence_separate(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let observed = chain("observed", &["session_parent_request_lineage"]);
        let stored = json!({
            "governed_transaction": with_chain(&observed),
            "governed_transaction_diagnostics": {"lineageReferences": {"sessionAnchorId": "anchor"}}
        });
        let projected = sanitize_governed_transaction_projection(
            extract_governed_transaction_metadata(Some(&stored))?.ok_or("missing transaction")?,
        );
        let local = projected
            .strong
            .call_chain
            .as_ref()
            .ok_or("missing observed chain")?;
        assert_eq!(
            local.evidence_class,
            GovernedProvenanceEvidenceClass::Observed
        );
        assert_eq!(local.evidence_sources.len(), 1);
        assert_eq!(
            projected
                .diagnostics
                .ok_or("missing diagnostics")?
                .lineage_references
                .session_anchor_id
                .as_deref(),
            Some("anchor")
        );

        let asserted = chain("asserted", &[]);
        let stored = json!({
            "governed_transaction": with_chain(&asserted),
            "governed_transaction_diagnostics": {"assertedCallChain": asserted}
        });
        let projected = sanitize_governed_transaction_projection(
            extract_governed_transaction_metadata(Some(&stored))?.ok_or("missing transaction")?,
        );
        assert!(projected.strong.call_chain.is_none());
        let context = authorization_transaction_context_from_projection(&projected);
        assert_eq!(
            context
                .call_chain
                .ok_or("missing assertion")?
                .evidence_class,
            GovernedProvenanceEvidenceClass::Asserted
        );
        Ok(())
    }

    #[test]
    fn stored_governed_retired_and_unknown_evidence_fail_before_projection() {
        let local = chain("observed", &["session_parent_request_lineage"]);
        for bad in ["upstream_delegator_proof", "private-unknown-source"] {
            for class in ["asserted", "observed", "verified"] {
                let rejected = chain(class, &["session_parent_request_lineage", bad]);
                assert_refused(
                    json!({"governed_transaction": with_chain(&rejected)}),
                    INVALID_TRANSACTION,
                );
                assert_refused(
                    json!({
                        "governed_transaction": with_chain(&local),
                        "governed_transaction_diagnostics": {"assertedCallChain": rejected}
                    }),
                    INVALID_DIAGNOSTICS,
                );
            }
        }
        for (field, value) in [
            ("upstreamProof", Value::Null),
            ("upstreamProof", json!({"payload": "private-proof"})),
            ("continuationTokenId", Value::Null),
            ("continuationTokenId", json!("private-token")),
        ] {
            let mut rejected = chain("asserted", &[]);
            rejected[field] = value;
            assert_refused(
                json!({"governed_transaction": with_chain(&rejected)}),
                INVALID_TRANSACTION,
            );
            assert_refused(
                json!({
                    "governed_transaction": with_chain(&local),
                    "governed_transaction_diagnostics": {"assertedCallChain": rejected}
                }),
                INVALID_DIAGNOSTICS,
            );
        }
    }

    #[test]
    fn stored_governed_diagnostics_cannot_substitute_or_upgrade_assertions() {
        for diagnostics in [
            json!({"assertedCallChain": null}),
            json!({"assertedCallChain": []}),
            json!({"assertedCallChain": chain("observed", &["session_parent_request_lineage"])}),
            json!({"assertedCallChain": chain("verified", &["capability_origin_subject"])}),
            json!({"lineageReferences": []}),
            json!({"lineageReferences": {"sessionAnchorId": " "}}),
            json!({"lineageReferences": {"private-unknown-member": "private-value"}}),
            json!({"private-unknown-member": "private-value"}),
        ] {
            assert_refused(
                json!({
                    "governed_transaction": transaction(),
                    "governed_transaction_diagnostics": diagnostics
                }),
                INVALID_DIAGNOSTICS,
            );
        }

        let mut changed = chain("asserted", &[]);
        changed["parentRequestId"] = json!("private-substitution");
        assert_refused(
            json!({
                "governed_transaction": with_chain(&chain("asserted", &[])),
                "governed_transaction_diagnostics": {"assertedCallChain": changed}
            }),
            INVALID_DIAGNOSTICS,
        );
    }
}
