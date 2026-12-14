use super::*;

#[test]
fn original_bundle_limit_precedes_consuming_replay_admission() {
    let mut bundle = agent_web_bundle(AgentWebCase::Valid);
    let store = Arc::new(CapturingReplayStore::default());
    let trust = agent_web_fixture_trust().with_standard_webhooks_replay_store(store.clone());
    for index in 0..4096 {
        bundle
            .artifacts
            .insert(format!("unused-{index}"), Vec::new());
    }
    let error = verify_agent_web_interop_with_trust_and_consume_replays(&bundle, &trust)
        .test_expect_err("collection must be bounded before replay admission");
    assert!(matches!(
        error,
        chio_transaction_passport::TransactionPassportError::EvidenceLimit
    ));
    assert_eq!(
        store.entries.lock().test_expect("capture store lock").len(),
        0
    );
}

// #2054: the unsigned bound receipt test was removed. Receipts are read only
// after the D2 envelope sidecar refusal, so no bundle reaches that check
// until B4.
