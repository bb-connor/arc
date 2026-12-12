//! Stored receipts count only under a currently trusted kernel key.
//!
//! Storage is not trust: the store accepts any self-consistent receipt, so
//! every consumer filters by the trusted set at query time and re-verifies each
//! receipt it counts under the enrolled key.

use super::support::*;
use chio_kernel::{
    CostAttributionQuery, ReceiptTrustError, SharedEvidenceQuery, TrustedKernelKeys,
};

fn admin() -> chio_kernel::ReceiptReadContext {
    chio_kernel::ReceiptReadContext::local_operator_admin_all()
}

fn analytics_query() -> ReceiptAnalyticsQuery {
    ReceiptAnalyticsQuery {
        read_context: Some(admin()),
        ..ReceiptAnalyticsQuery::default()
    }
}

fn feed_query() -> BehavioralFeedQuery {
    BehavioralFeedQuery {
        read_context: Some(admin()),
        ..BehavioralFeedQuery::default()
    }
}

fn operator_query() -> OperatorReportQuery {
    OperatorReportQuery {
        read_context: Some(admin()),
        ..OperatorReportQuery::default()
    }
}

fn shared_evidence_query() -> SharedEvidenceQuery {
    SharedEvidenceQuery {
        read_context: Some(admin()),
        ..SharedEvidenceQuery::default()
    }
}

fn cost_query() -> CostAttributionQuery {
    CostAttributionQuery {
        read_context: Some(admin()),
        ..CostAttributionQuery::default()
    }
}

/// Receipt ids each consumer reports or counts, under `trusted`.
struct ConsumerView {
    analytics_receipts: u64,
    feed_matching: u64,
    feed_receipt_ids: Vec<String>,
    compliance_matching: u64,
    cost_attribution_matching: u64,
    shared_evidence_local_receipts: u64,
}

fn consumer_view(store: &SqliteReceiptStore, trusted: &TrustedKernelKeys) -> ConsumerView {
    let analytics = store
        .query_receipt_analytics(&analytics_query(), trusted)
        .test_unwrap();
    let (_, _, _, selection) = store
        .query_behavioral_feed_receipts(&feed_query(), trusted)
        .test_unwrap();
    let compliance = store
        .query_compliance_report(&operator_query(), trusted)
        .test_unwrap();
    let cost = store
        .query_cost_attribution_report(&cost_query(), trusted)
        .test_unwrap();
    let shared = store
        .query_shared_evidence_report(&shared_evidence_query(), trusted)
        .test_unwrap();
    ConsumerView {
        analytics_receipts: analytics.summary.total_receipts,
        feed_matching: selection.matching_receipts,
        feed_receipt_ids: selection
            .receipts
            .into_iter()
            .map(|row| row.receipt_id)
            .collect(),
        compliance_matching: compliance.matching_receipts,
        cost_attribution_matching: cost.summary.matching_receipts,
        shared_evidence_local_receipts: shared.summary.matching_local_receipts,
    }
}

fn financial_receipt(id: &str, timestamp: u64, keypair: &Keypair) -> ChioReceipt {
    let mut body = sample_receipt_with_keypair(id, timestamp, keypair).body();
    body.metadata = Some(serde_json::json!({
        "financial": FinancialReceiptMetadata {
            grant_index: 0,
            cost_charged: 7,
            currency: "USD".to_string(),
            budget_remaining: Some(100),
            budget_total: Some(200),
            delegation_depth: 0,
            root_budget_holder: "root-agent".to_string(),
            payment_reference: None,
            settlement_status: SettlementStatus::Settled,
            cost_breakdown: None,
            oracle_evidence: None,
            attempted_cost: None,
        }
    }));
    ChioReceipt::sign(body, keypair).test_unwrap()
}

fn store_with_one_receipt_per_kernel(
    prefix: &str,
    enrolled: &Keypair,
    unenrolled: &Keypair,
) -> (tempfile::TempDir, SqliteReceiptStore) {
    let (directory, path) = temp_db(prefix).test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    store
        .append_chio_receipt(&financial_receipt("rcpt-enrolled", 10, enrolled))
        .test_unwrap();
    // Bypass the append route entirely: the store accepts any
    // self-consistent receipt, whoever signed it.
    store
        .append_chio_receipt(&financial_receipt("rcpt-unenrolled", 11, unenrolled))
        .test_unwrap();
    (directory, store)
}

#[test]
fn receipt_inserted_directly_under_an_unenrolled_key_is_absent_from_every_consumer() {
    let enrolled = Keypair::from_seed(&[0x51; 32]);
    let unenrolled = Keypair::from_seed(&[0x52; 32]);
    let (_directory, store) =
        store_with_one_receipt_per_kernel("chio-trust-direct-insert", &enrolled, &unenrolled);
    let trusted = TrustedKernelKeys::new([enrolled.public_key()]).test_unwrap();

    let view = consumer_view(&store, &trusted);
    assert_eq!(view.analytics_receipts, 1);
    assert_eq!(view.feed_matching, 1);
    assert_eq!(view.feed_receipt_ids, vec!["rcpt-enrolled".to_string()]);
    assert_eq!(view.compliance_matching, 1);
    assert_eq!(view.cost_attribution_matching, 1);
    // No federated share is imported, so no local receipt matches one. The
    // query still reads and re-verifies the trusted rows only (see the
    // forged-column test).
    assert_eq!(view.shared_evidence_local_receipts, 0);

    // The checkpoint range is a contiguous claim log, so it cannot skip the
    // unenrolled receipt: the checkpoint is refused rather than signed.
    let error = store
        .create_next_receipt_checkpoint(10, &enrolled, &trusted)
        .test_unwrap_err();
    assert!(
        matches!(
            &error,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            ) if receipt_id == "rcpt-unenrolled"
        ),
        "unexpected checkpoint result: {error:?}"
    );
    assert!(store.load_latest_checkpoint().test_unwrap().is_none());
}

#[test]
fn receipt_from_an_enrolled_kernel_reaches_every_consumer() {
    let first = Keypair::from_seed(&[0x53; 32]);
    let second = Keypair::from_seed(&[0x54; 32]);
    let (_directory, store) =
        store_with_one_receipt_per_kernel("chio-trust-positive-control", &first, &second);
    let trusted = TrustedKernelKeys::new([first.public_key(), second.public_key()]).test_unwrap();

    let view = consumer_view(&store, &trusted);
    assert_eq!(view.analytics_receipts, 2);
    assert_eq!(view.feed_matching, 2);
    assert_eq!(view.feed_receipt_ids.len(), 2);
    assert_eq!(view.compliance_matching, 2);
    assert_eq!(view.cost_attribution_matching, 2);
}

#[test]
fn kernel_removed_from_the_set_drops_its_receipts_from_later_queries() {
    let kept = Keypair::from_seed(&[0x55; 32]);
    let removed = Keypair::from_seed(&[0x56; 32]);
    let (_directory, store) =
        store_with_one_receipt_per_kernel("chio-trust-removed-kernel", &kept, &removed);

    let before = TrustedKernelKeys::new([kept.public_key(), removed.public_key()]).test_unwrap();
    assert_eq!(consumer_view(&store, &before).analytics_receipts, 2);

    // Membership is read at query time, never fixed at insert.
    let after = TrustedKernelKeys::new([kept.public_key()]).test_unwrap();
    let view = consumer_view(&store, &after);
    assert_eq!(view.analytics_receipts, 1);
    assert_eq!(view.feed_matching, 1);
    assert_eq!(view.feed_receipt_ids, vec!["rcpt-enrolled".to_string()]);
    assert_eq!(view.compliance_matching, 1);
    assert_eq!(view.cost_attribution_matching, 1);
}

#[test]
fn stored_rows_carry_the_kernel_key_id_of_their_signer() {
    let kernel = Keypair::from_seed(&[0x57; 32]);
    let (_directory, path) = temp_db("chio-trust-key-id-column").test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    store
        .append_chio_receipt(&sample_receipt_with_keypair("rcpt-key-id", 1, &kernel))
        .test_unwrap();
    let stored: String = store
        .connection()
        .test_unwrap()
        .query_row(
            "SELECT kernel_key_id FROM chio_tool_receipts WHERE receipt_id = 'rcpt-key-id'",
            [],
            |row| row.get(0),
        )
        .test_unwrap();
    assert_eq!(
        stored,
        chio_kernel::KernelKeyId::of(&kernel.public_key()).to_hex()
    );
}

/// A row whose stored `kernel_key_id` is rewritten to an enrolled id passes
/// the SQL filter, so every consumer that counts it must refuse on
/// re-verification rather than count it.
#[test]
fn receipt_with_a_forged_kernel_key_id_column_is_refused_by_every_consumer() {
    let enrolled = Keypair::from_seed(&[0x58; 32]);
    let unenrolled = Keypair::from_seed(&[0x59; 32]);
    let (_directory, store) =
        store_with_one_receipt_per_kernel("chio-trust-forged-column", &enrolled, &unenrolled);
    let trusted = TrustedKernelKeys::new([enrolled.public_key()]).test_unwrap();
    {
        let connection = store.connection().test_unwrap();
        connection
            .execute_batch("DROP TRIGGER IF EXISTS chio_tool_receipts_reject_update;")
            .test_unwrap();
        connection
            .execute(
                "UPDATE chio_tool_receipts SET kernel_key_id = ?1 WHERE receipt_id = 'rcpt-unenrolled'",
                rusqlite::params![chio_kernel::KernelKeyId::of(&enrolled.public_key()).to_hex()],
            )
            .test_unwrap();
    }

    let is_trust_refusal =
        |error: &ReceiptStoreError| matches!(error, ReceiptStoreError::ReceiptTrust(_));
    let analytics = store
        .query_receipt_analytics(&analytics_query(), &trusted)
        .test_unwrap_err();
    assert!(is_trust_refusal(&analytics), "analytics: {analytics:?}");
    let feed = store
        .query_behavioral_feed_receipts(&feed_query(), &trusted)
        .test_unwrap_err();
    assert!(
        matches!(
            &feed,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            ) if receipt_id == "rcpt-unenrolled"
        ),
        "behavioral feed: {feed:?}"
    );
    let compliance = store
        .query_compliance_report(&operator_query(), &trusted)
        .test_unwrap_err();
    assert!(is_trust_refusal(&compliance), "compliance: {compliance:?}");
    let shared = store
        .query_shared_evidence_report(&shared_evidence_query(), &trusted)
        .test_unwrap_err();
    assert!(is_trust_refusal(&shared), "shared evidence: {shared:?}");
    let cost = store
        .query_cost_attribution_report(&cost_query(), &trusted)
        .test_unwrap_err();
    assert!(is_trust_refusal(&cost), "cost attribution: {cost:?}");
}

#[test]
fn behavioral_feed_refuses_to_sign_over_a_receipt_with_a_bad_signature() {
    let kernel = Keypair::from_seed(&[0x5a; 32]);
    let (_directory, path) = temp_db("chio-trust-feed-bad-signature").test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    let victim = sample_receipt_with_keypair("rcpt-feed-victim", 1, &kernel);
    let donor = sample_receipt_with_keypair("rcpt-feed-donor", 2, &kernel);
    store.append_chio_receipt(&victim).test_unwrap();
    store.append_chio_receipt(&donor).test_unwrap();
    let trusted = TrustedKernelKeys::single(kernel.public_key());
    assert_eq!(
        store
            .query_behavioral_feed_receipts(&feed_query(), &trusted)
            .test_unwrap()
            .3
            .matching_receipts,
        2
    );

    // The row stays under the enrolled key id; only its signature is wrong.
    tamper_canonical_bytes_of_uncheckpointed_receipt(&store, "rcpt-feed-victim", |receipt| {
        receipt.signature = donor.signature.clone();
    });

    let error = store
        .query_behavioral_feed_receipts(&feed_query(), &trusted)
        .test_unwrap_err();
    assert!(
        matches!(
            &error,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            ) if receipt_id == "rcpt-feed-victim"
        ),
        "unexpected feed result: {error:?}"
    );
}

#[test]
fn checkpoint_refuses_to_cover_a_receipt_with_a_bad_signature() {
    let kernel = Keypair::from_seed(&[0x5b; 32]);
    let (_directory, path) = temp_db("chio-trust-checkpoint-bad-signature").test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    let victim = sample_receipt_with_keypair("rcpt-checkpoint-victim", 1, &kernel);
    let donor = sample_receipt_with_keypair("rcpt-checkpoint-donor", 2, &kernel);
    store.append_chio_receipt(&victim).test_unwrap();
    store.append_chio_receipt(&donor).test_unwrap();
    tamper_canonical_bytes_of_uncheckpointed_receipt(&store, "rcpt-checkpoint-victim", |receipt| {
        receipt.signature = donor.signature.clone();
    });

    let trusted = TrustedKernelKeys::single(kernel.public_key());
    let error = store
        .create_next_receipt_checkpoint(10, &kernel, &trusted)
        .test_unwrap_err();
    assert!(
        matches!(
            &error,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            ) if receipt_id == "rcpt-checkpoint-victim"
        ),
        "unexpected checkpoint result: {error:?}"
    );
    assert!(store.load_latest_checkpoint().test_unwrap().is_none());
}

#[test]
fn checkpoint_range_with_one_untrusted_receipt_is_refused_whole() {
    let kernel = Keypair::from_seed(&[0x5e; 32]);
    let other = Keypair::from_seed(&[0x5f; 32]);
    let (_directory, path) = temp_db("chio-trust-checkpoint-whole-range").test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    for (id, timestamp, signer) in [
        ("rcpt-range-first", 1, &kernel),
        ("rcpt-range-untrusted", 2, &other),
        ("rcpt-range-last", 3, &kernel),
    ] {
        store
            .append_chio_receipt(&sample_receipt_with_keypair(id, timestamp, signer))
            .test_unwrap();
    }

    // A Merkle range cannot skip a row, so the builder refuses the whole
    // range rather than filtering the untrusted receipt out of it.
    let error = store
        .create_next_receipt_checkpoint(
            10,
            &kernel,
            &TrustedKernelKeys::single(kernel.public_key()),
        )
        .test_unwrap_err();
    assert!(
        matches!(
            &error,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { receipt_id }
            ) if receipt_id == "rcpt-range-untrusted"
        ),
        "unexpected checkpoint result: {error:?}"
    );
    assert!(store.load_latest_checkpoint().test_unwrap().is_none());
}

#[test]
fn checkpoint_signer_outside_the_trusted_set_is_refused() {
    let kernel = Keypair::from_seed(&[0x5c; 32]);
    let other = Keypair::from_seed(&[0x5d; 32]);
    let (_directory, path) = temp_db("chio-trust-checkpoint-untrusted").test_unwrap();
    let store = SqliteReceiptStore::open(&path).test_unwrap();
    store
        .append_chio_receipt(&sample_receipt_with_keypair(
            "rcpt-checkpoint-own",
            1,
            &kernel,
        ))
        .test_unwrap();

    let error = store
        .create_next_receipt_checkpoint(10, &kernel, &TrustedKernelKeys::single(other.public_key()))
        .test_unwrap_err();
    assert!(
        matches!(
            error,
            ReceiptStoreError::ReceiptTrust(
                ReceiptTrustError::UnverifiedReceiptInSignedArtifact { .. }
            )
        ),
        "unexpected checkpoint result: {error:?}"
    );

    let created = store
        .create_next_receipt_checkpoint(
            10,
            &kernel,
            &TrustedKernelKeys::single(kernel.public_key()),
        )
        .test_unwrap();
    assert!(created.created);
}
