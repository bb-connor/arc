//! Signed historical rows exercise read-time validation independently of the
//! current append guard. Both rows share every filter except timestamp.
use super::*;
use crate::receipt_store::tests::support::{
    capability_issuer_keypair, receipt_test_keypair, receipt_trust, store_trust, test_trusted,
    with_test_keys,
};
use chio_core::capability::token::CapabilityTokenBody;
use chio_core::crypto::Keypair;
use chio_core::crypto::{AuthorityRole, RoleSigner};
use chio_core::receipt::{body::ChioReceiptBody, decision::ToolCallAction};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn valid_signed_receipt_cannot_supply_another_rows_totals() -> TestResult {
    let (_directory, store) = population(metered_metadata(), metered_metadata())?;
    let conn = store.connection()?;
    let mut statement = conn.prepare(
        "SELECT older.seq, older.raw_json, older.kernel_key_id, older.receipt_id AS signed_id,
                newer.receipt_id AS stored_receipt_id
         FROM chio_tool_receipts older JOIN chio_tool_receipts newer
           ON older.seq < newer.seq",
    )?;
    let mut rows = statement.query([])?;
    let row = rows.next()?.ok_or("missing crossed projection")?;
    let signed_id: String = row.get("signed_id")?;
    // The signer index check refuses the crossed row under the signed body's id.
    let result = report_receipt(row, test_trusted());
    assert!(
        matches!(
            &result,
            Err(ReceiptStoreError::ReceiptTrust(
                chio_kernel::receipt_store::ReceiptTrustError::StoredReceiptIdMismatch { receipt_id }
            )) if receipt_id == &signed_id
        ),
        "{result:?}"
    );
    assert!(rows.next()?.is_none());
    Ok(())
}

pub(super) fn metered_metadata() -> Value {
    json!({
        "governed_transaction": {
            "intent_id": "intent",
            "intent_hash": "hash",
            "server_id": "server",
            "tool_name": "tool",
            "purpose": "audit",
            "approval": {"token_id": "token", "approver_key": "approver", "approved": true},
            "metered_billing": {
                "settlementMode": "hold_capture",
                "quote": {
                    "quoteId": "quote",
                    "provider": "meterco",
                    "billingUnit": "tokens",
                    "quotedUnits": 100,
                    "quotedCost": {"units": 400, "currency": "USD"},
                    "issuedAt": 900
                },
                "maxBilledUnits": 110
            }
        }
    })
}

pub(super) fn population(
    older: Value,
    newer: Value,
) -> TestResult<(tempfile::TempDir, SqliteReceiptStore)> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("governed-reports.db");
    let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
    let mut writer = Connection::open(&path)?;
    let tx = writer.transaction()?;
    let signer = receipt_test_keypair();
    let subject = Keypair::from_seed(&[0x62; 32]).public_key().id();
    let issuer_key = Arc::new(capability_issuer_keypair());
    let issuer = issuer_key.public_key().id();
    let grants = json!({"grants": [{
        "server_id": "server", "tool_name": "tool", "operations": ["invoke"],
        "dpop_required": true
    }]});
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-report".into(),
            issuer,
            subject,
            scope: serde_json::from_value(grants)?,
            issued_at: 1,
            expires_at: 3_000,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, issuer_key),
    )?;
    assert_eq!(
        tx.execute(
            "INSERT INTO capability_lineage
         (capability_id, subject_key, issuer_key, issued_at, expires_at, grants_json,
          provenance, signed_capability_json)
         VALUES ('cap-report', ?1, ?2, 1, 3000, ?3, 'signed_token', ?4)",
            params![
                subject.to_hex(),
                issuer.to_hex(),
                serde_json::to_string(&capability.scope)?,
                serde_json::to_string(&capability)?
            ],
        )?,
        1
    );
    for (timestamp, mut metadata) in [(1_000_u64, older), (2_000, newer)] {
        metadata
            .as_object_mut()
            .ok_or("expected metadata object")?
            .insert(
                "attribution".into(),
                json!({
                    "subject_key": subject.to_hex(), "issuer_key": issuer.to_hex(),
                    "grant_index": 0, "delegation_depth": 0
                }),
            );
        let receipt = ChioReceipt::sign(
            ChioReceiptBody {
                id: format!("report-{timestamp}"),
                timestamp,
                capability_id: "cap-report".into(),
                tool_server: "server".into(),
                tool_name: "tool".into(),
                action: ToolCallAction::from_parameters(json!({}))?,
                decision: Some(Decision::Allow),
                receipt_kind: Default::default(),
                boundary_class: Default::default(),
                observation_outcome: None,
                tool_origin: Default::default(),
                redaction_mode: Default::default(),
                actor_chain: Vec::new(),
                content_hash: sha256_hex(b"content"),
                policy_hash: sha256_hex(b"policy"),
                evidence: Vec::new(),
                metadata: Some(metadata),
                trust_level: Default::default(),
                tenant_id: None,
                signer: signer.public_key().id(),
                subject: Some(subject),
            },
            &signer,
        )?;
        assert!(receipt.verify_signature(&signer.public_key())?);
        let cost = receipt_cost_projection(&receipt)?;
        assert_eq!(
            tx.execute(
                "INSERT INTO chio_tool_receipts
             (receipt_id, timestamp, capability_id, tool_server, tool_name, subject_key,
              issuer_key, grant_index, decision_kind, policy_hash, content_hash, raw_json,
              cost_currency, cost_charged_be, attempted_cost_be, kernel_key_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 'allow', ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    receipt.id,
                    i64::try_from(timestamp)?,
                    receipt.capability_id,
                    receipt.tool_server,
                    receipt.tool_name,
                    subject.to_hex(),
                    issuer.to_hex(),
                    receipt.policy_hash,
                    receipt.content_hash,
                    serde_json::to_string(&receipt)?,
                    cost.currency,
                    cost.charged,
                    cost.attempted,
                    receipt.signer.to_hex()
                ],
            )?,
            1
        );
    }
    tx.commit()?;
    Ok((directory, store))
}

fn queries() -> (BehavioralFeedQuery, OperatorReportQuery) {
    let feed = BehavioralFeedQuery {
        read_context: Some(ReceiptReadContext::local_operator_admin_all()),
        capability_id: Some("cap-report".into()),
        receipt_limit: Some(1),
        ..BehavioralFeedQuery::default()
    };
    let mut operator = feed.to_operator_report_query();
    operator.authorization_limit = Some(1);
    (feed, operator)
}

#[test]
fn governed_reports_count_the_whole_valid_population_before_paging() -> TestResult {
    let mut older = metered_metadata();
    older["governed_transaction"]["approval"]["approved"] = json!(false);
    older["governed_transaction"]["max_amount"] = json!({"units": 50, "currency": "USD"});
    let (_directory, store) = population(older, metered_metadata())?;
    let (feed, operator) = queries();
    let (settlement, actions, billing, selection) = store.query_behavioral_feed_receipts(&feed)?;
    assert_eq!(selection.matching_receipts, 2);
    assert_eq!(selection.receipts.len(), 1);
    let page = selection.receipts.first().ok_or("missing newest receipt")?;
    assert_eq!(page.timestamp, 2_000);
    assert!(page.authorized);
    assert_eq!(settlement.not_applicable_receipts, 2);
    assert_eq!(actions.governed_receipts, 2);
    assert_eq!(actions.approval_receipts, 2);
    assert_eq!(actions.approved_receipts, 1);
    assert_eq!(actions.max_amount_receipts, 1);
    assert_eq!(billing.metered_receipts, 2);
    assert_eq!(billing.missing_evidence_receipts, 2);
    assert_eq!(billing.actionable_receipts, 2);

    let context = store.query_authorization_context_report(&operator)?;
    assert_eq!(context.summary.matching_receipts, 2);
    assert_eq!(context.summary.returned_receipts, 1);
    assert!(context.summary.truncated);
    assert_eq!(context.summary.approval_receipts, actions.approval_receipts);
    assert_eq!(context.summary.approved_receipts, actions.approved_receipts);
    assert_eq!(
        context.summary.max_amount_receipts,
        actions.max_amount_receipts
    );
    assert_eq!(
        context.summary.metered_billing_receipts,
        billing.metered_receipts
    );
    assert_eq!(context.summary.dpop_bound_receipts, 2);
    let pack = store.query_authorization_review_pack(&operator)?;
    assert_eq!(pack.summary.matching_receipts, 2);
    assert!(pack.summary.truncated);
    assert_eq!(pack.records.len(), 1);
    let record = pack.records.first().ok_or("missing review record")?;
    assert_eq!(record.receipt_id, page.receipt_id);
    assert_eq!(record.signed_receipt.id, record.receipt_id);
    Ok(())
}

fn refused_before_limit(older: Value, expected: &str) -> TestResult {
    let (_directory, store) = population(older, metered_metadata())?;
    let (mut feed, mut operator) = queries();
    assert!(matches!(store.query_behavioral_feed_receipts(&feed),
        Err(ReceiptStoreError::Canonical(reason)) if reason == expected));
    assert!(
        matches!(store.query_authorization_context_report(&operator),
        Err(ReceiptStoreError::Canonical(reason)) if reason == expected)
    );
    assert!(matches!(store.query_authorization_review_pack(&operator),
        Err(ReceiptStoreError::Canonical(reason)) if reason == expected));

    // The same page succeeds when the older receipt is outside the filters.
    feed.since = Some(2_000);
    operator.since = feed.since;
    let (_, actions, _, selection) = store.query_behavioral_feed_receipts(&feed)?;
    assert_eq!(selection.matching_receipts, 1);
    assert_eq!(actions.approved_receipts, 1);
    let context = store.query_authorization_context_report(&operator)?;
    assert_eq!(context.summary.approved_receipts, 1);
    assert!(!context.summary.truncated);
    Ok(())
}

#[test]
fn governed_reports_refuse_older_malformed_and_null_approval_before_limit() -> TestResult {
    for approval in [
        Value::Null,
        json!({"token_id": "token", "approver_key": "approver", "approved": 1}),
        json!(["token", "approver", null, true]),
    ] {
        let mut older = metered_metadata();
        older["governed_transaction"]["approval"] = approval;
        refused_before_limit(older, "invalid stored governed transaction metadata")?;
    }
    Ok(())
}

#[test]
fn governed_reports_refuse_older_orphan_or_invalid_diagnostics_before_limit() -> TestResult {
    let mut invalid = metered_metadata();
    invalid["governed_transaction_diagnostics"] = json!({"assertedCallChain": null});
    for older in [
        json!({"governed_transaction_diagnostics": {}}),
        json!({"governed_transaction_diagnostics": null}),
        invalid,
    ] {
        refused_before_limit(older, "invalid stored governed transaction diagnostics")?;
    }
    Ok(())
}

#[test]
fn governed_reports_distinguish_unapproved_and_ordinary_receipts() -> TestResult {
    let mut no_approval = metered_metadata();
    no_approval
        .get_mut("governed_transaction")
        .and_then(Value::as_object_mut)
        .ok_or("missing transaction")?
        .remove("approval")
        .ok_or("missing approval")?;
    let (_directory, store) = population(no_approval, json!({"other": true}))?;
    let (feed, operator) = queries();
    let (_, actions, billing, selection) = store.query_behavioral_feed_receipts(&feed)?;
    assert_eq!(selection.matching_receipts, 2);
    assert!(selection
        .receipts
        .first()
        .ok_or("missing page")?
        .governed
        .is_none());
    assert_eq!(actions.governed_receipts, 1);
    assert_eq!(actions.approval_receipts, 0);
    assert_eq!(billing.metered_receipts, 1);
    let context = store.query_authorization_context_report(&operator)?;
    assert_eq!(context.summary.matching_receipts, 1);
    assert_eq!(context.summary.approval_receipts, 0);
    assert_eq!(
        context
            .receipts
            .first()
            .ok_or("missing authorization")?
            .timestamp,
        1_000
    );
    Ok(())
}

#[test]
fn credit_losses_validate_older_matching_rows_before_limit() -> TestResult {
    let mut loss = metered_metadata();
    loss["financial"] = json!({
        "grant_index": 0, "cost_charged": 100, "currency": "USD",
        "budget_remaining": null, "budget_total": null, "delegation_depth": 0,
        "root_budget_holder": "holder", "settlement_status": "failed"
    });
    let mut invalid = loss.clone();
    invalid["governed_transaction"]["approval"] = Value::Null;
    let (_directory, store) = population(invalid, loss)?;
    let (mut feed, _) = queries();
    assert!(matches!(store.query_recent_credit_loss_receipts(&feed, 1),
        Err(ReceiptStoreError::Canonical(reason)) if reason == "invalid stored governed transaction metadata"));
    feed.since = Some(2_000);
    let (count, receipts) = store.query_recent_credit_loss_receipts(&feed, 1)?;
    assert_eq!(count, 1);
    let loss = receipts.first().ok_or("missing loss")?;
    assert_eq!(loss.settlement_status, SettlementStatus::Failed);
    assert!(loss.action_required);
    Ok(())
}

#[test]
fn metered_totals_and_evidence_follow_the_pinned_read_snapshot() -> TestResult {
    let (directory, store) = population(metered_metadata(), metered_metadata())?;
    let (feed, operator) = queries();
    let mut reader = store.connection()?;
    let snapshot = reader.transaction()?;
    let newest: String = snapshot.query_row(
        "SELECT receipt_id FROM chio_tool_receipts WHERE timestamp = 2000",
        [],
        |row| row.get(0),
    )?;
    // The sidecar arrives after selection but before the nested evidence lookup.
    let writer = Connection::open(directory.path().join("governed-reports.db"))?;
    assert_eq!(
        writer.execute(
            "INSERT INTO metered_billing_reconciliations
         (receipt_id, adapter_kind, evidence_id, observed_units, billed_cost_units,
          billed_cost_currency, recorded_at, reconciliation_state, updated_at)
         VALUES (?1, 'adapter', 'evidence', 111, 401, 'USD', 2001, 'reconciled', 2001)",
            [&newest],
        )?,
        1
    );
    let before = SqliteReceiptStore::query_metered_billing_summary_on_connection(
        &snapshot,
        &operator,
        test_trusted(),
    )?;
    assert_eq!(before.missing_evidence_receipts, 2);
    assert_eq!(before.evidence_attached_receipts, 0);
    assert_eq!(before.reconciled_receipts, 0);
    snapshot.commit()?;
    drop(reader);
    let (_, _, after, page) = store.query_behavioral_feed_receipts(&feed)?;
    assert_eq!(after.missing_evidence_receipts, 1);
    assert_eq!(after.evidence_attached_receipts, 1);
    assert_eq!(after.over_quoted_units_receipts, 1);
    assert_eq!(after.over_max_billed_units_receipts, 1);
    assert_eq!(after.over_quoted_cost_receipts, 1);
    assert_eq!(after.reconciled_receipts, 1);
    assert_eq!(after.actionable_receipts, 1);
    let row = page.receipts.first().ok_or("missing page")?;
    assert_eq!(row.receipt_id, newest);
    let metered = row
        .metered_reconciliation
        .as_ref()
        .ok_or("missing reconciliation")?;
    assert_eq!(
        metered.reconciliation_state,
        MeteredBillingReconciliationState::Reconciled
    );
    assert!(
        metered.exceeds_quoted_units
            && metered.exceeds_max_billed_units
            && metered.exceeds_quoted_cost
    );
    assert!(!metered.action_required);
    Ok(())
}
