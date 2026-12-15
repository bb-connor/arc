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
