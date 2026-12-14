use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use chio_core::crypto::Keypair;
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
};
use chio_store_sqlite::SqliteReceiptStore;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};

const RECEIPTS_PER_BATCH: usize = 64;
const APPENDER_THREADS: usize = 8;

/// Receipts already in the table before the populated group's first measured
/// batch. Append cost is dominated by `fsync` and by the unique-index insert,
/// and only the second of those grows with history, so the two groups bracket
/// the append path rather than duplicating it.
const POPULATED_RECEIPTS: u64 = 20_000;

use chio_test_support::temp_sqlite_path;

fn receipt_for_index(index: u64) -> ChioReceipt {
    let keypair = bench_receipt_key();
    let action = match ToolCallAction::from_parameters(serde_json::json!({
        "index": index
    })) {
        Ok(action) => action,
        Err(error) => fail_bench(&format!("valid tool call action: {error}")),
    };
    match ChioReceipt::sign(
        ChioReceiptBody {
            id: format!("bench-receipt-{index}"),
            timestamp: index,
            capability_id: format!("bench-capability-{index}"),
            tool_server: "bench-server".to_string(),
            tool_name: "bench-tool".to_string(),
            action,
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: format!("bench-content-{index}"),
            policy_hash: "bench-policy".to_string(),
            evidence: Vec::new(),
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: keypair.public_key().id(),
            subject: None,
        },
        &keypair,
    ) {
        Ok(receipt) => receipt,
        Err(error) => fail_bench(&format!("sign receipt: {error}")),
    }
}

fn bench_store_receipt_write_throughput(c: &mut Criterion) {
    measure_append_throughput(c, "store_receipt_write_throughput", 0);
    measure_append_throughput(
        c,
        "store_receipt_write_throughput_populated",
        POPULATED_RECEIPTS,
    );
}

fn measure_append_throughput(c: &mut Criterion, name: &str, populate: u64) {
    let (_path_dir, path) = temp_sqlite_path("chio-store-receipt-write-bench");
    let store = match SqliteReceiptStore::open(&path, bench_receipt_trust()) {
        Ok(store) => store,
        Err(error) => fail_bench(&format!("open sqlite receipt store: {error}")),
    };
    let receipt_index = AtomicU64::new(1);

    for _ in 0..populate {
        let index = receipt_index.fetch_add(1, Ordering::Relaxed);
        if let Err(error) = store.append_chio_receipt_returning_seq(&receipt_for_index(index)) {
            fail_bench(&format!("populate receipt: {error}"));
        }
    }
    if populate > 0 {
        if let Err(error) = store.flush_receipt_writes() {
            fail_bench(&format!("flush populated receipts: {error}"));
        }
    }

    c.bench_function(name, |b| {
        b.iter_batched(
            || {
                let first_index =
                    receipt_index.fetch_add(RECEIPTS_PER_BATCH as u64, Ordering::Relaxed);
                (0..RECEIPTS_PER_BATCH)
                    .map(|offset| receipt_for_index(first_index + offset as u64))
                    .collect::<Vec<_>>()
            },
            |receipts| {
                let seqs = append_receipts_concurrently(&store, &receipts);
                black_box(seqs);
            },
            BatchSize::SmallInput,
        );
    });

    if let Err(error) = store.flush_receipt_writes() {
        fail_bench(&format!("flush receipt writes: {error}"));
    }
    let _ = std::fs::remove_file(path);
}

fn append_receipts_concurrently(store: &SqliteReceiptStore, receipts: &[ChioReceipt]) -> Vec<u64> {
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in receipts.chunks(RECEIPTS_PER_BATCH / APPENDER_THREADS) {
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(
                        |receipt| match store.append_chio_receipt_returning_seq(receipt) {
                            Ok(seq) => seq,
                            Err(error) => fail_bench(&format!("append receipt: {error}")),
                        },
                    )
                    .collect::<Vec<_>>()
            }));
        }

        handles
            .into_iter()
            .flat_map(|handle| match handle.join() {
                Ok(seqs) => seqs,
                Err(_) => fail_bench("append thread panicked"),
            })
            .collect()
    })
}

/// Seed of the one Receipt key the bench store pins.
const BENCH_RECEIPT_SEED: [u8; 32] = [0x42; 32];

fn bench_receipt_key() -> Keypair {
    Keypair::from_seed(&BENCH_RECEIPT_SEED)
}

/// Pin the bench Receipt key under an independent enrollment.
fn bench_receipt_trust() -> chio_kernel::receipt_store::ReceiptTrustSource {
    let enrolled = match chio_core::crypto::DisjointRoleKeys::from_pins([(
        chio_core::crypto::AuthorityRole::Receipt,
        bench_receipt_key().public_key(),
    )]) {
        Ok(enrolled) => enrolled,
        Err(error) => fail_bench(&format!("enroll bench receipt key: {error}")),
    };
    match chio_kernel::receipt_store::TrustedKernelKeys::new(
        [bench_receipt_key().public_key()],
        &enrolled,
    ) {
        Ok(trusted) => chio_kernel::receipt_store::ReceiptTrustSource::fixed(trusted),
        Err(error) => fail_bench(&format!("trust bench receipt key: {error}")),
    }
}

fn fail_bench(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

criterion_group!(benches, bench_store_receipt_write_throughput);
criterion_main!(benches);
