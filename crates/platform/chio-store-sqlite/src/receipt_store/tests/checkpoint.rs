use super::super::*;
use super::support::*;

#[test]
fn store_and_load_checkpoint_by_seq() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-store");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    // Append 5 receipts.
    let mut seqs = Vec::new();
    for i in 0..5usize {
        let receipt = sample_receipt_with_id(&format!("rcpt-store-{i}"));
        let seq = store
            .append_chio_receipt_returning_seq(&receipt)
            .test_unwrap();
        seqs.push(seq);
    }

    // Build checkpoint.
    let bytes = canonical_receipt_bytes(&store, seqs[0], seqs[4]);
    let cp = build_checkpoint(
        1,
        seqs[0],
        seqs[4],
        &bytes,
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();

    // Store and retrieve.
    ReceiptStore::store_checkpoint(&store, &cp).test_unwrap();
    let loaded = store.load_checkpoint_by_seq(1).test_unwrap();
    assert!(loaded.is_some(), "checkpoint should be loadable");
    let loaded = loaded.test_unwrap();
    assert_eq!(loaded.body.checkpoint_seq, 1);
    assert_eq!(loaded.body.tree_size, 5);
    assert_eq!(loaded.body.batch_start_seq, seqs[0]);
    assert_eq!(loaded.body.batch_end_seq, seqs[4]);
    assert_eq!(
        loaded.signature.to_text(),
        cp.signature.to_text(),
        "signature should round-trip"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn store_checkpoint_reimport_compares_the_signed_body_not_the_signature() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-reimport");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    for index in 0..2usize {
        store
            .append_chio_receipt_returning_seq(&sample_receipt_with_id(&format!(
                "rcpt-reimport-{index}"
            )))
            .test_unwrap();
    }
    let bytes = canonical_receipt_bytes(&store, 1, 2);
    let first = build_checkpoint(
        1,
        1,
        2,
        &bytes,
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &first).test_unwrap();

    // ML-DSA signing is randomized: the same body signed again verifies but
    // carries different signature bytes. It is the same checkpoint.
    let mut resigned = first.clone();
    resigned.signature = checkpoint_test_keypair()
        .sign_wrapped(
            chio_core::receipt::checkpoint::CHECKPOINT_SCHEMA,
            &chio_core::CanonicalBytes::from_serializable(&resigned.body).test_unwrap(),
        )
        .test_unwrap();
    assert_ne!(first.signature, resigned.signature);
    ReceiptStore::store_checkpoint(&store, &resigned).test_unwrap();
    let loaded = store
        .load_checkpoint_by_seq(1)
        .test_unwrap()
        .test_expect("checkpoint 1");
    assert_eq!(loaded, first);

    // A different body at the same seq still conflicts.
    let mut divergent = first.clone();
    divergent.body.issued_at = first.body.issued_at.saturating_add(1);
    divergent.signature = checkpoint_test_keypair()
        .sign_wrapped(
            chio_core::receipt::checkpoint::CHECKPOINT_SCHEMA,
            &chio_core::CanonicalBytes::from_serializable(&divergent.body).test_unwrap(),
        )
        .test_unwrap();
    let error = ReceiptStore::store_checkpoint(&store, &divergent).test_unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflict: checkpoint 1 already exists with different content"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn store_checkpoint_rejects_first_checkpoint_that_skips_committed_prefix() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-skipped-prefix");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let first_receipt = sample_receipt_with_id("rcpt-prefix-1");
    let second_receipt = sample_receipt_with_id("rcpt-prefix-2");
    store
        .append_chio_receipt_returning_seq(&first_receipt)
        .test_unwrap();
    let second_seq = store
        .append_chio_receipt_returning_seq(&second_receipt)
        .test_unwrap();

    let checkpoint = build_checkpoint(
        1,
        second_seq,
        second_seq,
        &canonical_receipt_bytes(&store, second_seq, second_seq),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();

    let error = ReceiptStore::store_checkpoint(&store, &checkpoint).test_unwrap_err();
    assert!(
        error
            .to_string()
            .contains("first checkpoint must start at entry_seq 1"),
        "unexpected error: {error}"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn load_checkpoint_by_seq_returns_none_for_missing() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-missing");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    let result = store.load_checkpoint_by_seq(999).test_unwrap();
    assert!(result.is_none());
    let _ = fs::remove_file(path);
}

#[test]
fn store_checkpoint_rejects_contiguous_successor_without_predecessor_digest() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-missing-predecessor-digest");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let mut seqs = Vec::new();
    for i in 0..2usize {
        let receipt = sample_receipt_with_id(&format!("rcpt-missing-digest-{i}"));
        seqs.push(
            store
                .append_chio_receipt_returning_seq(&receipt)
                .test_unwrap(),
        );
    }

    let first = build_checkpoint(
        1,
        seqs[0],
        seqs[0],
        &canonical_receipt_bytes(&store, seqs[0], seqs[0]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &first).test_unwrap();

    let second = build_checkpoint(
        2,
        seqs[1],
        seqs[1],
        &canonical_receipt_bytes(&store, seqs[1], seqs[1]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();

    let error = ReceiptStore::store_checkpoint(&store, &second).test_unwrap_err();
    assert!(
        error.to_string().contains("missing predecessor digest")
            || error
                .to_string()
                .contains("checkpoint predecessor digest is required"),
        "unexpected error: {error}"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn trait_store_checkpoint_enforces_predecessor_continuity() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-continuity");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let mut seqs = Vec::new();
    for i in 0..4usize {
        let receipt = sample_receipt_with_id(&format!("rcpt-predecessor-{i}"));
        seqs.push(
            store
                .append_chio_receipt_returning_seq(&receipt)
                .test_unwrap(),
        );
    }

    let first = build_checkpoint(
        1,
        seqs[0],
        seqs[1],
        &canonical_receipt_bytes(&store, seqs[0], seqs[1]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &first).test_unwrap();

    let second = build_checkpoint(
        2,
        seqs[3],
        seqs[3],
        &canonical_receipt_bytes(&store, seqs[3], seqs[3]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    let error = ReceiptStore::store_checkpoint(&store, &second).test_unwrap_err();
    assert!(
        error.to_string().contains("predecessor continuity"),
        "unexpected error: {error}"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn trait_store_checkpoint_installs_immutable_checkpoint_triggers() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-immutable");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let receipt = sample_receipt_with_id("rcpt-immutable-1");
    let seq = store
        .append_chio_receipt_returning_seq(&receipt)
        .test_unwrap();
    let checkpoint = build_checkpoint(
        1,
        seq,
        seq,
        &canonical_receipt_bytes(&store, seq, seq),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &checkpoint).test_unwrap();

    let error = store
        .connection()
        .test_unwrap()
        .execute(
            "UPDATE kernel_checkpoints SET issued_at = issued_at + 1 WHERE checkpoint_seq = 1",
            [],
        )
        .test_unwrap_err();
    assert!(
        error
            .to_string()
            .contains("kernel checkpoints are immutable"),
        "unexpected error: {error}"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn frontier_rebuild_rejects_merkle_root_mirror_divergence() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-frontier-mirror");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    let receipt_seq = store
        .append_chio_receipt_returning_seq(&sample_receipt_with_id("frontier-mirror-receipt"))
        .test_unwrap();
    let checkpoint = build_checkpoint(
        1,
        receipt_seq,
        receipt_seq,
        &canonical_receipt_bytes(&store, receipt_seq, receipt_seq),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &checkpoint).test_unwrap();

    let signed_leaf =
        chio_kernel_core::evidence_verify::checkpoint_chain_leaf_hash(&checkpoint.body)
            .test_unwrap();
    assert_eq!(
        load_checkpoint_chain_leaf_hashes(&store.connection().test_unwrap(), &test_checkpoints())
            .test_unwrap(),
        vec![signed_leaf],
        "an intact row must rebuild from its signed body"
    );

    let divergent_root = chio_core::hashing::Hash::zero();
    assert_ne!(divergent_root, checkpoint.body.merkle_root);
    let connection = store.connection().test_unwrap();
    connection
        .execute_batch("DROP TRIGGER IF EXISTS kernel_checkpoints_reject_update;")
        .test_unwrap();
    let changed = connection
        .execute(
            "UPDATE kernel_checkpoints SET merkle_root = ?1 WHERE checkpoint_seq = 1",
            rusqlite::params![divergent_root.to_hex()],
        )
        .test_unwrap();
    assert_eq!(changed, 1);

    let error =
        load_checkpoint_chain_leaf_hashes(&connection, &test_checkpoints()).test_unwrap_err();
    assert!(
        error.to_string().contains("merkle_root column")
            && error.to_string().contains("does not match signed body"),
        "frontier rebuild must reject a divergent merkle_root mirror: {error}"
    );

    let _ = fs::remove_file(path);
}

#[test]
fn create_next_receipt_checkpoint_respects_max_batch() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-create-next-max-batch");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    for index in 0..5 {
        store
            .append_chio_receipt_returning_seq(&sample_receipt_with_id(&format!(
                "rcpt-create-next-max-batch-{index}"
            )))
            .test_unwrap();
    }

    let report = <SqliteReceiptStore as ReceiptStore>::create_next_receipt_checkpoint(
        &store,
        2,
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();

    assert!(report.created);
    assert_eq!(report.checkpoint_seq, Some(1));
    assert_eq!(report.batch_start_seq, Some(1));
    assert_eq!(report.batch_end_seq, Some(2));
    assert_eq!(report.latest_committed_entry_seq, 5);
    assert_eq!(report.latest_checkpointed_entry_seq, 2);
    assert_eq!(
        store
            .receipt_checkpoint_status(Some(2))
            .test_unwrap()
            .next_range,
        Some(chio_kernel::ReceiptCheckpointRange {
            start_seq: 3,
            end_seq: 4
        })
    );

    let _ = fs::remove_file(path);
}

#[test]
fn concurrent_create_next_receipt_checkpoint_produces_one_checkpoint() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-create-next-concurrent");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    for index in 0..3 {
        store
            .append_chio_receipt_returning_seq(&sample_receipt_with_id(&format!(
                "rcpt-create-next-concurrent-{index}"
            )))
            .test_unwrap();
    }
    drop(store);

    const CONCURRENT_WRITERS: usize = 8;
    let stores = (0..CONCURRENT_WRITERS)
        .map(|_| {
            SqliteReceiptStore::open(&path, store_trust())
                .map(with_test_keys)
                .test_unwrap()
        })
        .collect::<Vec<_>>();
    let barrier = Arc::new(Barrier::new(CONCURRENT_WRITERS));
    let mut handles = Vec::new();
    for store in stores {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            store
                .create_next_receipt_checkpoint(10, checkpoint_signer(&checkpoint_role_signer()))
                .test_unwrap()
        }));
    }

    let reports = handles
        .into_iter()
        .map(|handle| handle.join().unwrap_or_else(|_| panic!("thread panicked")))
        .collect::<Vec<_>>();

    assert_eq!(reports.iter().filter(|report| report.created).count(), 1);
    assert!(reports
        .iter()
        .all(|report| report.latest_checkpointed_entry_seq == 3));

    let reopened = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    let status = reopened.receipt_checkpoint_status(Some(10)).test_unwrap();
    assert!(status.healthy);
    assert_eq!(status.latest_checkpoint_seq, Some(1));
    assert_eq!(status.latest_checkpointed_entry_seq, 3);
    assert!(status.next_range.is_none());

    let _ = fs::remove_file(path);
}

#[test]
fn store_checkpoint_accepts_contiguous_predecessor() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-predecessor");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let mut seqs = Vec::new();
    for i in 0..4usize {
        let receipt = sample_receipt_with_id(&format!("rcpt-contiguous-predecessor-{i}"));
        seqs.push(
            store
                .append_chio_receipt_returning_seq(&receipt)
                .test_unwrap(),
        );
    }

    let first = build_checkpoint(
        1,
        seqs[0],
        seqs[1],
        &canonical_receipt_bytes(&store, seqs[0], seqs[1]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &first).test_unwrap();

    let second = build_checkpoint_with_previous(
        2,
        seqs[2],
        seqs[3],
        &canonical_receipt_bytes(&store, seqs[2], seqs[3]),
        checkpoint_signer(&checkpoint_role_signer()),
        Some(
            &chio_kernel_core::evidence_verify::validate_checkpoint(&first, &**static_role_keys())
                .test_unwrap(),
        ),
        &[
            chio_kernel_core::evidence_verify::checkpoint_chain_leaf_hash(&first.body)
                .test_unwrap(),
        ],
    )
    .test_unwrap();
    ReceiptStore::store_checkpoint(&store, &second).test_unwrap();

    let loaded = store
        .load_checkpoint_by_seq(2)
        .test_unwrap()
        .test_expect("second checkpoint");
    assert_eq!(
        loaded.body.previous_checkpoint_sha256,
        second.body.previous_checkpoint_sha256
    );

    let _ = fs::remove_file(path);
}

#[test]
fn store_checkpoint_projects_tree_heads_and_predecessor_witnesses() {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-tree-heads");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();

    let mut seqs = Vec::new();
    for i in 0..4usize {
        let receipt =
            sample_receipt_with_id_and_timestamp(&format!("tree-head-{i}"), 100 + i as u64);
        seqs.push(
            store
                .append_chio_receipt_returning_seq(&receipt)
                .test_unwrap(),
        );
    }

    let first = build_checkpoint(
        1,
        seqs[0],
        seqs[1],
        &canonical_receipt_bytes(&store, seqs[0], seqs[1]),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    store.store_checkpoint(&first).test_unwrap();

    let second = build_checkpoint_with_previous(
        2,
        seqs[2],
        seqs[3],
        &canonical_receipt_bytes(&store, seqs[2], seqs[3]),
        checkpoint_signer(&checkpoint_role_signer()),
        Some(
            &chio_kernel_core::evidence_verify::validate_checkpoint(&first, &**static_role_keys())
                .test_unwrap(),
        ),
        &[
            chio_kernel_core::evidence_verify::checkpoint_chain_leaf_hash(&first.body)
                .test_unwrap(),
        ],
    )
    .test_unwrap();
    store.store_checkpoint(&second).test_unwrap();

    let tree_heads = load_checkpoint_tree_head_rows(&store);
    assert_eq!(
        tree_heads,
        vec![
            (1, seqs[0], first.body.tree_size as u64, None),
            (
                2,
                seqs[2],
                second.body.tree_size as u64,
                second.body.previous_checkpoint_sha256.clone(),
            ),
        ]
    );

    let witnesses = load_checkpoint_predecessor_witness_rows(&store);
    assert_eq!(
        witnesses,
        vec![(
            1,
            2,
            second.body.previous_checkpoint_sha256.clone().test_unwrap(),
        )]
    );
    let first_publication =
        build_checkpoint_publication(&first, &**static_role_keys()).test_unwrap();
    let second_publication =
        build_checkpoint_publication(&second, &**static_role_keys()).test_unwrap();
    let publications = load_checkpoint_publication_metadata_rows(&store);
    assert_eq!(
        publications,
        vec![
            (
                first_publication.checkpoint_seq,
                first_publication.schema,
                first_publication.merkle_root.to_hex(),
                first_publication.published_at,
                first_publication.signer.to_hex(),
                first_publication.log_tree_size,
                first_publication.entry_start_seq,
                first_publication.entry_end_seq,
                first_publication.previous_checkpoint_sha256,
            ),
            (
                second_publication.checkpoint_seq,
                second_publication.schema,
                second_publication.merkle_root.to_hex(),
                second_publication.published_at,
                second_publication.signer.to_hex(),
                second_publication.log_tree_size,
                second_publication.entry_start_seq,
                second_publication.entry_end_seq,
                second_publication.previous_checkpoint_sha256,
            ),
        ]
    );

    let reopened = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    assert_eq!(load_checkpoint_tree_head_rows(&reopened), tree_heads);
    assert_eq!(
        load_checkpoint_predecessor_witness_rows(&reopened),
        witnesses
    );
    assert_eq!(
        load_checkpoint_publication_metadata_rows(&reopened),
        publications
    );

    let _ = fs::remove_file(path);
}

#[test]
fn record_checkpoint_publication_trust_anchor_binding_is_idempotent_and_visible_in_export_summary()
{
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-publication-binding");
    let store = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    let first_receipt = sample_receipt_with_id("publication-binding-first");
    let second_receipt = sample_receipt_with_id("publication-binding-second");
    let first_seq = store
        .append_chio_receipt_returning_seq(&first_receipt)
        .test_unwrap();
    let second_seq = store
        .append_chio_receipt_returning_seq(&second_receipt)
        .test_unwrap();
    let first = build_checkpoint(
        1,
        first_seq,
        first_seq,
        &canonical_receipt_bytes(&store, first_seq, first_seq),
        checkpoint_signer(&checkpoint_role_signer()),
    )
    .test_unwrap();
    let second = build_checkpoint_with_previous(
        2,
        second_seq,
        second_seq,
        &canonical_receipt_bytes(&store, second_seq, second_seq),
        checkpoint_signer(&checkpoint_role_signer()),
        Some(
            &chio_kernel_core::evidence_verify::validate_checkpoint(&first, &**static_role_keys())
                .test_unwrap(),
        ),
        &[
            chio_kernel_core::evidence_verify::checkpoint_chain_leaf_hash(&first.body)
                .test_unwrap(),
        ],
    )
    .test_unwrap();

    store.store_checkpoint(&first).test_unwrap();
    store.store_checkpoint(&second).test_unwrap();

    let second_publication =
        build_checkpoint_publication(&second, &**static_role_keys()).test_unwrap();
    let binding = chio_core::receipt::checkpoint::CheckpointPublicationTrustAnchorBinding {
        publication_identity: chio_core::receipt::checkpoint::CheckpointPublicationIdentity::new(
            chio_core::receipt::checkpoint::CheckpointPublicationIdentityKind::LocalLog,
            second_publication.log_id.clone(),
        ),
        trust_anchor_identity: chio_core::receipt::checkpoint::CheckpointTrustAnchorIdentity::new(
            chio_core::receipt::checkpoint::CheckpointTrustAnchorIdentityKind::TransparencyRoot,
            "root-set-1",
        ),
        trust_anchor_ref: "anchor-root-1".to_string(),
        signer_cert_ref: "cert-chain-1".to_string(),
        publication_profile_version: "phase4-pilot".to_string(),
    };

    store
        .record_checkpoint_publication_trust_anchor_binding(second.body.checkpoint_seq, &binding)
        .test_unwrap();
    store
        .record_checkpoint_publication_trust_anchor_binding(second.body.checkpoint_seq, &binding)
        .test_unwrap();

    assert_eq!(
        load_checkpoint_publication_trust_anchor_binding_rows(&store),
        vec![(second.body.checkpoint_seq, binding.clone())]
    );

    let summary = store
        .build_evidence_export_transparency_summary(&[first.clone(), second.clone()])
        .test_unwrap();
    assert!(summary.publications[0].trust_anchor_binding.is_none());
    assert_eq!(
        summary.publications[1].trust_anchor_binding.as_ref(),
        Some(&binding)
    );

    let reopened = SqliteReceiptStore::open(&path, store_trust())
        .map(with_test_keys)
        .test_unwrap();
    assert_eq!(
        load_checkpoint_publication_trust_anchor_binding_rows(&reopened),
        vec![(second.body.checkpoint_seq, binding.clone())]
    );
    let reopened_summary = reopened
        .build_evidence_export_transparency_summary(&[first.clone(), second.clone()])
        .test_unwrap();
    assert_eq!(
        reopened_summary.publications[1]
            .trust_anchor_binding
            .as_ref(),
        Some(&binding)
    );

    let _ = fs::remove_file(path);
}

fn checkpoint_row_count(path: &std::path::Path) -> Result<i64, Box<dyn std::error::Error>> {
    let connection = rusqlite::Connection::open(path)?;
    Ok(
        connection.query_row("SELECT COUNT(*) FROM kernel_checkpoints", [], |row| {
            row.get(0)
        })?,
    )
}

#[test]
fn checkpoint_signed_by_a_receipt_key_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let receipt_key = receipt_test_keypair();
    // A misconfigured operator pins the Receipt key as a Checkpoint key too.
    let colliding = Arc::new(chio_core::crypto::DisjointRoleKeys::from_pins([(
        chio_core::crypto::AuthorityRole::Checkpoint,
        receipt_key.public_key(),
    )])?);
    let resolver = crate::receipt_store::support::CheckpointKeys::new(&*colliding, test_trusted());
    assert!(
        chio_core::crypto::RoleKeyResolver::resolve(
            &resolver,
            chio_core::crypto::AuthorityRole::Checkpoint,
            &receipt_key.public_key().id(),
        )
        .is_none(),
        "a Receipt key must never resolve as a Checkpoint key"
    );

    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-receipt-key-signer");
    let store = SqliteReceiptStore::open(
        &path,
        crate::ReceiptStoreTrust::new(receipt_trust()).with_checkpoint_signer_keys(colliding),
    )?;
    store.append_chio_receipt_returning_seq(&sample_receipt_with_keypair(
        "rcpt-receipt-key-checkpoint",
        1,
        &receipt_key,
    ))?;
    store.flush_receipt_writes()?;
    let receipt_key_signer = checkpoint_role_signer_for(&receipt_key);
    assert!(
        store
            .create_next_receipt_checkpoint(1, checkpoint_signer(&receipt_key_signer))
            .is_err(),
        "the store must not issue a checkpoint under a Receipt key"
    );
    let bytes = canonical_receipt_bytes(&store, 1, 1);
    let forged = build_checkpoint(1, 1, 1, &bytes, checkpoint_signer(&receipt_key_signer))?;
    let error = ReceiptStore::store_checkpoint(&store, &forged)
        .err()
        .ok_or("a checkpoint signed by a Receipt key must be refused")?;
    assert!(
        error.to_string().contains("Receipt key"),
        "unexpected refusal: {error}"
    );
    drop(store);
    assert_eq!(checkpoint_row_count(&path)?, 0);

    // Control: the same receipt checkpoints under the distinct Checkpoint key.
    let (_control_dir, control_path) = temp_sqlite_path("chio-receipts-cp-distinct-signer");
    let control = SqliteReceiptStore::open(&control_path, store_trust()).map(with_test_keys)?;
    control.append_chio_receipt_returning_seq(&sample_receipt_with_keypair(
        "rcpt-receipt-key-checkpoint",
        1,
        &receipt_key,
    ))?;
    control.flush_receipt_writes()?;
    control.create_next_receipt_checkpoint(1, checkpoint_signer(&checkpoint_role_signer()))?;
    assert!(control.load_checkpoint_by_seq(1)?.is_some());
    Ok(())
}

#[test]
fn store_without_checkpoint_keys_refuses_checkpoint_reads() -> Result<(), Box<dyn std::error::Error>>
{
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-no-checkpoint-keys");
    {
        let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
        store.append_chio_receipt_returning_seq(&sample_receipt_with_id("rcpt-no-cp-keys"))?;
        store.flush_receipt_writes()?;
        store.create_next_receipt_checkpoint(1, checkpoint_signer(&checkpoint_role_signer()))?;
        assert!(store.load_checkpoint_by_seq(1)?.is_some());
    }
    assert_eq!(checkpoint_row_count(&path)?, 1);

    // Reopen with receipt trust only: no Checkpoint resolver is installed.
    match SqliteReceiptStore::open(&path, receipt_trust()) {
        Err(error) => assert!(
            error.to_string().contains("checkpoint"),
            "open refused for an unrelated reason: {error}"
        ),
        Ok(bare) => {
            let error = bare
                .load_checkpoint_by_seq(1)
                .err()
                .ok_or("a store without checkpoint keys must refuse checkpoint reads")?;
            assert!(
                error
                    .to_string()
                    .contains("checkpoint signer keys are not configured"),
                "unexpected refusal: {error}"
            );
            assert!(bare
                .create_next_receipt_checkpoint(1, checkpoint_signer(&checkpoint_role_signer()))
                .is_err());
        }
    }
    Ok(())
}

/// A store reopened over a history that already holds checkpoints seeds its
/// writer under the Checkpoint keys given at open, so the restart serves.
#[test]
fn reopening_a_checkpointed_history_seeds_under_open_time_checkpoint_keys(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_path_dir, path) = temp_sqlite_path("chio-receipts-cp-reopen");
    {
        let store = SqliteReceiptStore::open(&path, store_trust()).map(with_test_keys)?;
        let mut seqs = Vec::new();
        for index in 0..3usize {
            let receipt = sample_receipt_with_id(&format!("rcpt-reopen-{index}"));
            seqs.push(store.append_chio_receipt_returning_seq(&receipt)?);
        }
        let bytes = canonical_receipt_bytes(&store, seqs[0], seqs[2]);
        let checkpoint = build_checkpoint(
            1,
            seqs[0],
            seqs[2],
            &bytes,
            checkpoint_signer(&checkpoint_role_signer()),
        )?;
        ReceiptStore::store_checkpoint(&store, &checkpoint)?;
        store.flush_receipt_writes()?;
    }

    let reopened = SqliteReceiptStore::open(&path, store_trust())?;
    assert!(reopened.wait_for_writer_seed(std::time::Duration::from_secs(30))?);
    reopened.wait_for_writer_ready(std::time::Duration::from_secs(30))?;
    reopened.append_chio_receipt_returning_seq(&sample_receipt_with_id("rcpt-reopen-after"))?;
    reopened.flush_receipt_writes()?;
    assert!(reopened.load_checkpoint_by_seq(1)?.is_some());

    // Without Checkpoint keys the same history refuses its seed.
    drop(reopened);
    let unpinned = SqliteReceiptStore::open(&path, receipt_trust())?;
    assert!(unpinned
        .wait_for_writer_seed(std::time::Duration::from_secs(30))
        .is_err());
    Ok(())
}
