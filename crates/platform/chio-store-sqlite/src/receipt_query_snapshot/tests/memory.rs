//! Every variable-length field a walker or fetch copies is
//! measured before it is allocated. A row over the per-row limit is a typed
//! resource outcome, and a step never owns more than its byte budget except
//! for its first row.
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use rusqlite::params;

use super::super::walk::{
    authenticate, check_sources, copy_checkpoints, copy_claims, copy_lineage, WalkError, WalkLimits,
};
use super::support::{context, limits, target, Fixture, Spec};

const MIB: u64 = 1024 * 1024;

fn tight() -> WalkLimits {
    WalkLimits {
        max_receipt_bytes: MIB,
        step_bytes: MIB,
        ..limits()
    }
}

fn row_cap<T: std::fmt::Debug>(result: Result<T, WalkError>) {
    match result {
        Err(WalkError::RowCap { .. }) => {}
        other => panic!("expected a typed per-row resource outcome, got {other:?}"),
    }
}

fn tail_fixture() -> Fixture {
    let fixture = Fixture::new(0);
    fixture.append_varied(0..6);
    fixture
}

#[test]
fn an_oversized_claim_receipt_id_with_small_raw_json_is_refused_before_allocation() {
    let fixture = tail_fixture();
    fixture
        .tamper()
        .execute(
            "UPDATE claim_receipt_log_entries SET receipt_id = ?1 WHERE entry_seq = 3",
            ["x".repeat(2 * 1024 * 1024)],
        )
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    row_cap(copy_claims(&ctx, 3, 3));
}

#[test]
fn claim_metadata_counts_toward_the_step_byte_budget() {
    let fixture = tail_fixture();
    let tamper = fixture.tamper();
    for entry in 1..=3 {
        // The claim copy reads each source row's signer index, so the source
        // row carries the same padded id and stays consistent with its claim.
        let padded = format!("{entry}-{}", "y".repeat(600 * 1024));
        tamper
            .execute(
                "UPDATE chio_tool_receipts SET receipt_id = ?1 WHERE seq = \
                 (SELECT source_seq FROM claim_receipt_log_entries \
                  WHERE entry_seq = ?2 AND receipt_kind = 'tool_receipt')",
                params![padded, entry],
            )
            .unwrap();
        tamper
            .execute(
                "UPDATE claim_receipt_log_entries SET receipt_id = ?1 WHERE entry_seq = ?2",
                params![padded, entry],
            )
            .unwrap();
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    let rows = copy_claims(&ctx, 1, 3).unwrap();
    // Each row is about 600 KiB of metadata: only the first fits a 1 MiB step.
    assert_eq!(rows.len(), 1);
}

#[test]
fn an_oversized_checkpoint_row_is_refused_before_allocation() {
    let fixture = Fixture::new(2);
    fixture.append_varied(0..4);
    fixture
        .tamper()
        .execute(
            "UPDATE kernel_checkpoints SET signature = ?1 WHERE checkpoint_seq = 1",
            ["s".repeat(2 * 1024 * 1024)],
        )
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    row_cap(copy_checkpoints(&ctx, 1, 2));
}

#[test]
fn an_oversized_archived_checkpoint_row_is_refused_before_allocation() {
    let fixture = Fixture::new(2);
    fixture.append_varied(0..6);
    assert!(fixture.rotate(1_800_000_000) > 0);
    fixture
        .tamper_archive()
        .execute(
            "UPDATE kernel_checkpoints SET statement_json = ?1 WHERE checkpoint_seq = 1",
            ["j".repeat(2 * 1024 * 1024)],
        )
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    row_cap(copy_checkpoints(&ctx, 1, 2));
}

fn insert_lineage(fixture: &Fixture, capability: &str, subject: &str, grants: &str) {
    fixture
        .tamper()
        .execute(
            "INSERT INTO capability_lineage (capability_id, subject_key, issuer_key, issued_at,
                expires_at, grants_json, delegation_depth, provenance)
             VALUES (?1, ?2, 'issuer', 1, 2, ?3, 0, 'signed_token')",
            params![capability, subject, grants],
        )
        .unwrap();
}

#[test]
fn an_oversized_lineage_row_is_refused_before_allocation_on_refresh() {
    let fixture = tail_fixture();
    insert_lineage(&fixture, "cap-1", &"z".repeat(2 * 1024 * 1024), "[]");
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    row_cap(copy_lineage(&ctx, 0, i64::MAX, 256));
}

#[test]
fn an_oversized_lineage_row_is_refused_before_a_projection_allocates_it() {
    let fixture = Fixture::new(0);
    // No signed attribution: the subject falls back to capability lineage.
    fixture.append(&Spec::new("no-attribution", 1_700_000_000));
    fixture.flush();
    insert_lineage(&fixture, "cap-1", "subject", &"g".repeat(2 * 1024 * 1024));
    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = context(&fixture.store, &cancel, tight());
    let rows = copy_claims(&ctx, 1, 1).unwrap();
    let entries = authenticate(&ctx, rows, None).unwrap();
    row_cap(check_sources(&ctx, &entries));
}

/// An unsigned lineage subject refreshed onto many receipts is interned
/// once. Once the lineage row is gone the source derives no subject, so the
/// source side of a recertification step is small; the owned side must be
/// measured before it is read, or every row materializes its own copy of
/// the shared subject.
#[test]
fn recertification_measures_owned_rows_before_reading_them() {
    use super::super::pass::{build_snapshot, retry_busy, Pass, PassMode, PassProgress};
    let fixture = Fixture::new(0);
    let rows = 64_u64;
    for index in 0..rows {
        let mut spec = Spec::new(format!("shared-{index}"), 1_700_000_000 + index);
        spec.capability = "cap-shared".into();
        fixture.append(&spec);
    }
    fixture.flush();
    let cancel = Arc::new(AtomicBool::new(false));
    let step = WalkLimits {
        step_rows: 128,
        step_bytes: 64 * 1024,
        ..tight()
    };
    let ctx = context(&fixture.store, &cancel, step);
    let (mut db, _) = build_snapshot(&ctx, target(&ctx), 64 * MIB, &mut |_, _| {}).unwrap();

    let subject = "s".repeat(256 * 1024);
    insert_lineage(&fixture, "cap-shared", &subject, "[]");
    let refreshed = db
        .refresh_subject("cap-shared", &subject, 0, 1_024)
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.len(), 64);
    fixture
        .tamper()
        .execute(
            "DELETE FROM capability_lineage WHERE capability_id = 'cap-shared'",
            [],
        )
        .unwrap();

    db.max_owned_range_bytes.set(0);
    let mut pass = Pass::new(PassMode::Recertify, target(&ctx));
    while let PassProgress::Continue = retry_busy(&ctx, || pass.step(&ctx, &mut db)).unwrap() {}
    let owned = db.max_owned_range_bytes.get();
    let one_row = u64::try_from(subject.len()).unwrap() + 4 * 1024;
    assert!(
        owned <= step.step_bytes + one_row,
        "one recertification step materialized {owned} owned bytes"
    );
    // The pass still compared every receipt and completed.
    assert_eq!(pass.progress().0, rows);

    // Narrowed steps waive no comparison: an owned row edited past the
    // first steps is refused.
    db.connection()
        .unwrap()
        .execute(
            "UPDATE snapshot_tool_receipt SET ts = ts + 1 WHERE entry_seq = ?1",
            [i64::try_from(rows).unwrap()],
        )
        .unwrap();
    let mut pass = Pass::new(PassMode::Recertify, target(&ctx));
    let outcome = loop {
        match retry_busy(&ctx, || pass.step(&ctx, &mut db)) {
            Ok(PassProgress::Continue) => {}
            other => break other.map(drop),
        }
    };
    assert!(
        matches!(outcome, Err(WalkError::Integrity(_))),
        "an edited owned row passed recertification: {outcome:?}"
    );
}
