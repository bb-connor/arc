use super::*;
use chio_test_support::prelude::*;

#[test]
fn local_reputation_compare_refuses_without_trust_service() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let missing = directory.path().join("absent-passport.json");
    let error = cmd_reputation_compare(ReputationCompareCommand {
        subject_public_key: "subject",
        passport_path: &missing,
        since: None,
        until: None,
        local_policy_path: None,
        verifier_policy_path: None,
        json_output: true,
        receipt_db_path: None,
        budget_db_path: None,
        control_url: None,
        control_token: None,
        receipt_trust: None,
    })
    .test_expect_err("local compare must refuse");
    assert!(
        error
            .to_string()
            .contains(LOCAL_REPUTATION_COMPARE_REQUIRES_TRUST_SERVICE),
        "unexpected refusal: {error}"
    );
}

#[test]
fn local_cli_refuses_signed_verifier_policy() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let path = directory.path().join("verifier-policy.json");
    let signed = serde_json::json!({
        "body": { "policy": {} },
        "signerKey": "pk1-embedded-signer-is-never-trusted",
        "signature": "sig1-unchecked",
    });
    std::fs::write(&path, serde_json::to_vec(&signed).test_unwrap()).test_unwrap();

    let error = load_passport_verifier_policy(&path)
        .test_expect_err("a signed verifier policy must be refused locally");
    assert!(
        error
            .to_string()
            .contains(LOCAL_SIGNED_VERIFIER_POLICY_REFUSED),
        "unexpected refusal: {error}"
    );
}

#[test]
fn imported_trust_without_policy_is_off_and_yields_no_signals() {
    let directory = chio_test_support::private_tempdir().test_unwrap();
    let store = SqliteReceiptStore::open(
        directory.path().join("receipts.db"),
        trust_control::TrustServiceConfig::test_receipt_trust(),
    )
    .test_expect("receipt store");

    let report = build_imported_trust_report(
        &store,
        None,
        "subject",
        None,
        None,
        1_700_000_000,
        &chio_reputation::ReputationConfig::default(),
    )
    .test_expect("imported trust off is not an error");
    assert!(
        report.is_none(),
        "no policy must produce no imported signals"
    );
}
