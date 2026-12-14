use super::*;

fn test_params(tool: &str) -> RecordParams {
    RecordParams {
        tool_name: tool.to_string(),
        server_id: "srv-1".to_string(),
        agent_id: "agent-1".to_string(),
        bytes_read: 100,
        bytes_written: 50,
        delegation_depth: 0,
        allowed: true,
    }
}

#[test]
fn empty_journal() {
    let journal = SessionJournal::new("sess-1".to_string());
    assert_eq!(journal.len().unwrap(), 0);
    assert!(journal.is_empty().unwrap());
    assert_eq!(journal.head_hash().unwrap(), ZERO_HASH);
}

#[test]
fn journal_entries_ring_caps_but_counts_stay_cumulative() {
    // The entries ring is bounded, but data_flow / tool_counts remain
    // cumulative, and the retained window stays hash-verifiable.
    let journal = SessionJournal::with_entry_cap("sess-cap".to_string(), 4);
    for i in 0..10u32 {
        journal
            .record(test_params(&format!("tool-{}", i % 2)))
            .unwrap();
    }
    assert!(
        journal.entries().unwrap().len() <= 4,
        "entries ring not capped"
    );
    let counts = journal.tool_counts().unwrap();
    let total: u64 = counts.values().sum();
    assert_eq!(total, 10, "cumulative counts must survive eviction");
    assert_eq!(
        journal.data_flow().unwrap().total_invocations,
        10,
        "cumulative invocation count must survive eviction"
    );
    // Sequence numbers keep climbing past the cap (monotonic, not len-based),
    // and the retained window remains internally verifiable across the
    // eviction boundary.
    let entries = journal.entries().unwrap();
    assert_eq!(entries.last().map(|e| e.sequence), Some(9));
    journal.verify_integrity().unwrap();
}

#[test]
fn from_memory_budget_honors_lowered_journal_caps() {
    // The CONFIGURED process memory budget must reach each per-session
    // journal. A budget lowering `journal_entry_cap` to 4 and
    // `journal_tool_counts_cap` to 3 must bound this journal at those caps, not
    // the compiled-in default of 4096; `from_memory_budget` threads the budget
    // through where `new` would read `defaults()`.
    let budget = chio_kernel::MemoryBudgetConfig {
        journal_entry_cap: 4,
        journal_tool_counts_cap: 3,
        ..chio_kernel::MemoryBudgetConfig::defaults()
    };
    let journal = SessionJournal::from_memory_budget("sess-budget".to_string(), &budget);

    // Flood distinct tool names: entries ring stays <= 4, distinct tool-counts
    // keys stay <= 3, while cumulative invocation totals still survive.
    for i in 0..100u32 {
        journal.record(test_params(&format!("tool-{i}"))).unwrap();
    }
    assert!(
        journal.entries().unwrap().len() <= 4,
        "configured journal_entry_cap did not take effect: {} entries",
        journal.entries().unwrap().len()
    );
    assert!(
        journal.tool_counts_len().unwrap() <= 3,
        "configured journal_tool_counts_cap did not take effect: {} keys",
        journal.tool_counts_len().unwrap()
    );
    assert_eq!(
        journal.data_flow().unwrap().total_invocations,
        100,
        "cumulative invocation total must survive eviction"
    );
}

#[test]
fn tool_counts_distinct_keys_are_capped_fail_closed() {
    // tool_counts is cumulative (survives ring eviction) but its DISTINCT-KEY
    // set must be bounded, or a writer that can influence tool
    // names (the journal only validates non-empty/trimmed/control-free, not
    // registry membership) could grow one long-lived per-session map without
    // bound. Cap the distinct keys fail-closed: already-seen tools keep
    // counting; a previously-unseen tool name past the cap is dropped so a
    // dependent predecessor check treats it as never-invoked.
    let journal = SessionJournal::with_caps("sess-tool-cap".to_string(), 1024, 2);

    // Fill the distinct-key cap with two legitimate tools.
    journal.record(test_params("setup")).unwrap();
    journal.record(test_params("helper")).unwrap();
    assert_eq!(journal.tool_counts_len().unwrap(), 2);

    // Already-seen tools keep counting cumulatively past the cap.
    journal.record(test_params("setup")).unwrap();
    journal.record(test_params("setup")).unwrap();
    let counts = journal.tool_counts().unwrap();
    assert_eq!(
        counts.get("setup"),
        Some(&3),
        "known tool must keep counting"
    );
    assert_eq!(counts.get("helper"), Some(&1));

    // Flood with many previously-unseen tool names: none are inserted, so the
    // distinct-key set never exceeds the cap.
    for i in 0..10_000u32 {
        journal
            .record(test_params(&format!("attacker-tool-{i}")))
            .unwrap();
    }
    assert_eq!(
        journal.tool_counts_len().unwrap(),
        2,
        "distinct-key set must stay at the cap under unbounded new tool names"
    );
    let counts = journal.tool_counts().unwrap();
    assert!(
        !counts.contains_key("attacker-tool-0"),
        "an overflow tool name must be treated as never-invoked (fail-closed)"
    );

    // The append-only journal itself is unaffected: every record still counts
    // toward the cumulative invocation total and the sequence ring.
    assert_eq!(journal.data_flow().unwrap().total_invocations, 10_004);
    journal.verify_integrity().unwrap();
}

#[test]
fn exported_head_hash_commits_to_evicted_prefix() {
    // Once the ring evicts a prefix, the exported head hash must still commit
    // to the dropped entries -- it must NOT collapse
    // to a hash of only the retained suffix, so an audit using the snapshot
    // can detect truncation or tampering of the evicted prefix.
    let journal = SessionJournal::with_entry_cap("sess-head".to_string(), 2);

    // Fill exactly to the cap: no eviction yet, so the head is the retained
    // tail entry hash.
    journal.record(test_params("t0")).unwrap();
    journal.record(test_params("t1")).unwrap();
    let retained_tail_before = journal
        .entries()
        .unwrap()
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap();
    assert_eq!(
        journal.head_hash().unwrap(),
        retained_tail_before,
        "pre-eviction head must be the most recent entry hash"
    );

    // Push past the cap: this evicts the prefix (t0, then t1).
    journal.record(test_params("t2")).unwrap();
    journal.record(test_params("t3")).unwrap();

    let head_after = journal.head_hash().unwrap();
    let retained_tail_after = journal
        .entries()
        .unwrap()
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap();
    assert_ne!(
        head_after, retained_tail_after,
        "exported head must fold the evicted prefix, not equal the retained suffix tail"
    );

    // The snapshot's head hash stays consistent with head_hash().
    assert_eq!(
        journal.snapshot().unwrap().head_hash,
        head_after,
        "snapshot head hash diverged from head_hash()"
    );
}

#[test]
fn single_entry() {
    let journal = SessionJournal::new("sess-1".to_string());
    let seq = journal.record(test_params("read_file")).unwrap();
    assert_eq!(seq, 0);
    assert_eq!(journal.len().unwrap(), 1);
    assert!(!journal.is_empty().unwrap());

    let entries = journal.entries().unwrap();
    assert_eq!(entries[0].prev_hash, ZERO_HASH);
    assert!(!entries[0].entry_hash.is_empty());
    assert_eq!(entries[0].tool_name, "read_file");
}

#[test]
fn record_rejects_padded_tool_name() {
    let journal = SessionJournal::new("sess-1".to_string());
    let mut params = test_params("read_file");
    params.tool_name = " read_file".to_string();

    let error = journal.record(params).unwrap_err();

    assert!(matches!(
        error,
        SessionJournalError::InvalidRecordField { field: "tool_name" }
    ));
}

#[test]
fn record_rejects_control_characters_in_identity_fields() {
    for (field, params) in [
        {
            let mut params = test_params("read\nfile");
            params.server_id = "srv-1".to_string();
            params.agent_id = "agent-1".to_string();
            ("tool_name", params)
        },
        {
            let mut params = test_params("read_file");
            params.server_id = "srv\t1".to_string();
            params.agent_id = "agent-1".to_string();
            ("server_id", params)
        },
        {
            let mut params = test_params("read_file");
            params.server_id = "srv-1".to_string();
            params.agent_id = "agent\r1".to_string();
            ("agent_id", params)
        },
    ] {
        let journal = SessionJournal::new(format!("sess-control-{field}"));

        let error = journal.record(params).unwrap_err();

        assert!(matches!(
            error,
            SessionJournalError::InvalidRecordField { field: actual } if actual == field
        ));
    }
}

#[test]
fn hash_chain_links() {
    let journal = SessionJournal::new("sess-chain".to_string());
    journal.record(test_params("read_file")).unwrap();
    journal.record(test_params("write_file")).unwrap();
    journal.record(test_params("bash")).unwrap();

    let entries = journal.entries().unwrap();
    assert_eq!(entries[0].prev_hash, ZERO_HASH);
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
    assert_eq!(entries[2].prev_hash, entries[1].entry_hash);
}

#[test]
fn integrity_check_passes() {
    let journal = SessionJournal::new("sess-integrity".to_string());
    for tool in &["read_file", "write_file", "bash", "http_request"] {
        journal.record(test_params(tool)).unwrap();
    }
    assert!(journal.verify_integrity().is_ok());
}

#[test]
fn cumulative_data_flow() {
    let journal = SessionJournal::new("sess-flow".to_string());
    journal
        .record(RecordParams {
            tool_name: "read_file".to_string(),
            server_id: "srv".to_string(),
            agent_id: "agent".to_string(),
            bytes_read: 200,
            bytes_written: 0,
            delegation_depth: 0,
            allowed: true,
        })
        .unwrap();
    journal
        .record(RecordParams {
            tool_name: "write_file".to_string(),
            server_id: "srv".to_string(),
            agent_id: "agent".to_string(),
            bytes_read: 0,
            bytes_written: 300,
            delegation_depth: 1,
            allowed: true,
        })
        .unwrap();

    let flow = journal.data_flow().unwrap();
    assert_eq!(flow.total_bytes_read, 200);
    assert_eq!(flow.total_bytes_written, 300);
    assert_eq!(flow.total_invocations, 2);
    assert_eq!(flow.max_delegation_depth, 1);
}

#[test]
fn tool_sequence_tracking() {
    let journal = SessionJournal::new("sess-seq".to_string());
    journal.record(test_params("read_file")).unwrap();
    journal.record(test_params("bash")).unwrap();
    journal.record(test_params("read_file")).unwrap();

    let seq = journal.tool_sequence().unwrap();
    assert_eq!(seq, vec!["read_file", "bash", "read_file"]);

    let counts = journal.tool_counts().unwrap();
    assert_eq!(counts.get("read_file"), Some(&2));
    assert_eq!(counts.get("bash"), Some(&1));
}

#[test]
fn snapshot_captures_guard_state_under_one_read_boundary() {
    let journal = SessionJournal::new("sess-snapshot".to_string());
    journal.record(test_params("read_file")).unwrap();
    journal
        .record(RecordParams {
            tool_name: "bash".to_string(),
            server_id: "srv-1".to_string(),
            agent_id: "agent-1".to_string(),
            bytes_read: 25,
            bytes_written: 10,
            delegation_depth: 2,
            allowed: false,
        })
        .unwrap();

    let snapshot = journal.snapshot().unwrap();

    assert_eq!(snapshot.session_id, "sess-snapshot");
    assert_eq!(snapshot.entry_count, 2);
    assert_eq!(snapshot.head_hash, journal.head_hash().unwrap());
    assert_eq!(snapshot.data_flow.total_bytes_read, 125);
    assert_eq!(snapshot.data_flow.total_bytes_written, 60);
    assert_eq!(snapshot.data_flow.total_invocations, 2);
    assert_eq!(snapshot.data_flow.max_delegation_depth, 2);
    assert_eq!(snapshot.tool_sequence, vec!["read_file", "bash"]);
    assert_eq!(snapshot.tool_counts.get("read_file"), Some(&1));
    assert_eq!(snapshot.tool_counts.get("bash"), Some(&1));
}

#[test]
fn snapshot_is_an_immutable_view_of_capture_time() {
    let journal = SessionJournal::new("sess-snapshot-stale".to_string());
    journal.record(test_params("read_file")).unwrap();

    let snapshot = journal.snapshot().unwrap();
    journal.record(test_params("write_file")).unwrap();

    assert_eq!(snapshot.entry_count, 1);
    assert_eq!(snapshot.tool_sequence, vec!["read_file"]);
    assert_eq!(snapshot.tool_counts.get("write_file"), None);
    assert_eq!(journal.len().unwrap(), 2);
}

#[test]
fn recent_entries_subset() {
    let journal = SessionJournal::new("sess-recent".to_string());
    for i in 0..10 {
        journal.record(test_params(&format!("tool_{i}"))).unwrap();
    }

    let recent = journal.recent_entries(3).unwrap();
    assert_eq!(recent.len(), 3);
    assert_eq!(recent[0].tool_name, "tool_7");
    assert_eq!(recent[1].tool_name, "tool_8");
    assert_eq!(recent[2].tool_name, "tool_9");
}

#[test]
fn recent_entries_all_when_fewer() {
    let journal = SessionJournal::new("sess-few".to_string());
    journal.record(test_params("tool_a")).unwrap();
    journal.record(test_params("tool_b")).unwrap();

    let recent = journal.recent_entries(10).unwrap();
    assert_eq!(recent.len(), 2);
}

#[test]
fn session_id_accessible() {
    let journal = SessionJournal::new("my-session-42".to_string());
    assert_eq!(journal.session_id(), "my-session-42");
}

#[test]
fn denied_invocations_tracked() {
    let journal = SessionJournal::new("sess-denied".to_string());
    journal
        .record(RecordParams {
            tool_name: "bash".to_string(),
            server_id: "srv".to_string(),
            agent_id: "agent".to_string(),
            bytes_read: 0,
            bytes_written: 0,
            delegation_depth: 0,
            allowed: false,
        })
        .unwrap();

    let entries = journal.entries().unwrap();
    assert!(!entries[0].allowed);
    // Denied invocations still count toward totals.
    let flow = journal.data_flow().unwrap();
    assert_eq!(flow.total_invocations, 1);
}

#[test]
fn entry_hash_separates_adjacent_string_fields() {
    fn first_hash(tool_name: &str, server_id: &str, agent_id: &str) -> String {
        compute_entry_hash(&JournalEntry {
            sequence: 0,
            prev_hash: ZERO_HASH.to_string(),
            entry_hash: String::new(),
            timestamp_secs: 42,
            tool_name: tool_name.to_string(),
            server_id: server_id.to_string(),
            agent_id: agent_id.to_string(),
            bytes_read: 1,
            bytes_written: 2,
            delegation_depth: 3,
            allowed: true,
        })
    }

    let left = first_hash("ab", "c", "d");
    let right = first_hash("a", "bc", "d");

    assert_ne!(left, right);
}

#[test]
fn entry_hash_determinism() {
    // Two entries with the same fields should produce the same hash.
    let e1 = JournalEntry {
        sequence: 0,
        prev_hash: ZERO_HASH.to_string(),
        entry_hash: String::new(),
        timestamp_secs: 1700000000,
        tool_name: "read_file".to_string(),
        server_id: "srv".to_string(),
        agent_id: "agent".to_string(),
        bytes_read: 100,
        bytes_written: 0,
        delegation_depth: 0,
        allowed: true,
    };
    let e2 = e1.clone();
    assert_eq!(compute_entry_hash(&e1), compute_entry_hash(&e2));
}

#[test]
fn entry_hash_changes_with_content() {
    let e1 = JournalEntry {
        sequence: 0,
        prev_hash: ZERO_HASH.to_string(),
        entry_hash: String::new(),
        timestamp_secs: 1700000000,
        tool_name: "read_file".to_string(),
        server_id: "srv".to_string(),
        agent_id: "agent".to_string(),
        bytes_read: 100,
        bytes_written: 0,
        delegation_depth: 0,
        allowed: true,
    };
    let mut e2 = e1.clone();
    e2.bytes_read = 999;
    assert_ne!(compute_entry_hash(&e1), compute_entry_hash(&e2));
}

#[test]
fn key_id_journal_roundtrip_and_eviction_preserve_chain() -> Result<(), Box<dyn std::error::Error>>
{
    // The journal accepts the canonical KeyId text as an opaque agent id.
    let agent_id = hex::encode([0x0a; 32]);
    let journal = SessionJournal::with_caps("sess-key-id".into(), 2, 1);
    let record = |tool| {
        journal.record(RecordParams {
            agent_id: agent_id.clone(),
            ..test_params(tool)
        })
    };
    assert_eq!(record("read")?, 0);
    assert_eq!(record("write")?, 1);
    let prefix = journal.entries()?;
    let [first, second] = prefix.as_slice() else {
        return Err("expected two entries before eviction".into());
    };
    assert_eq!(first.prev_hash, ZERO_HASH);
    assert_eq!(second.prev_hash, first.entry_hash);
    assert_eq!(journal.head_hash()?, second.entry_hash);

    // Fix only the wall clock for this independently computed SHA-256
    // vector. Each string, including the 64 ASCII id bytes, has a u64 LE length.
    let mut fixed = first.clone();
    fixed.timestamp_secs = 1_700_000_000;
    assert_eq!(
        compute_entry_hash(&fixed),
        "538c5f24f46ffb1fd7f4abcbb24273c7a76bc3959fd548a58b3c2a297dd1bd2d"
    );

    assert_eq!(record("write")?, 2);
    assert_eq!(record("write")?, 3);
    journal.verify_integrity()?;
    let json = serde_json::to_vec(&journal.entries()?)?;
    let wire: serde_json::Value = serde_json::from_slice(&json)?;
    assert_eq!(wire[0]["agent_id"], agent_id);
    let [third, mut last]: [JournalEntry; 2] = serde_json::from_slice(&json)?;
    assert_eq!((third.sequence, last.sequence), (2, 3));
    assert_eq!(third.prev_hash, second.entry_hash);
    assert_eq!(last.prev_hash, third.entry_hash);
    for entry in [first, second, &third, &last] {
        assert_eq!(entry.agent_id, agent_id);
        assert_eq!(entry.entry_hash, compute_entry_hash(entry));
    }

    // Rebuild the two evictions and exported head without the journal's fold helper.
    let fold = |prefix: &str, hash: &str| {
        hex::encode(
            Sha256::new()
                .chain_update((prefix.len() as u64).to_le_bytes())
                .chain_update(prefix)
                .chain_update(64_u64.to_le_bytes())
                .chain_update(hash)
                .finalize(),
        )
    };
    let evicted = fold(&fold("", &first.entry_hash), &second.entry_hash);
    let snapshot = journal.snapshot()?;
    assert_eq!(snapshot.head_hash, fold(&evicted, &last.entry_hash));
    assert_eq!(journal.head_hash()?, snapshot.head_hash);
    assert_eq!(snapshot.entry_count, 2);
    assert_eq!(snapshot.tool_sequence, ["write", "write"]);
    assert_eq!(snapshot.tool_counts, HashMap::from([("read".into(), 1)]));
    assert_eq!(snapshot.current_streak_tool.as_deref(), Some("write"));
    assert_eq!(snapshot.current_streak_len, 3);
    assert_eq!(snapshot.data_flow.total_invocations, 4);

    // Substituting another canonical id must invalidate the restored entry.
    last.agent_id.replace_range(63.., "b");
    assert_ne!(compute_entry_hash(&last), last.entry_hash);
    Ok(())
}

#[test]
fn serde_roundtrip() {
    let journal = SessionJournal::new("sess-serde".to_string());
    journal.record(test_params("read_file")).unwrap();

    let entries = journal.entries().unwrap();
    let json = serde_json::to_string_pretty(&entries).unwrap();
    let restored: Vec<JournalEntry> = serde_json::from_str(&json).unwrap();
    assert_eq!(entries.len(), restored.len());
    assert_eq!(entries[0].entry_hash, restored[0].entry_hash);
    assert_eq!(entries[0].tool_name, restored[0].tool_name);
}
