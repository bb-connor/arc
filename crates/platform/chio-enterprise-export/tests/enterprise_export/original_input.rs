use super::*;

#[test]
fn original_bundle_artifact_count_is_bounded_before_verification() {
    let mut bundle = enterprise_bundle(EnterpriseCase::Valid);
    for index in 0..4096 {
        bundle
            .artifacts
            .insert(format!("unused-{index}"), Vec::new());
    }
    let error =
        verify_enterprise_export(&bundle).test_expect_err("total input count must be bounded");
    assert!(matches!(
        error,
        chio_transaction_passport::TransactionPassportError::EvidenceLimit
    ));
}

// #2054: the schema-only telemetry receipt and auxiliary risk receipt parser
// tests were removed. Both checks run after the D2 risk report refusal, so
// no bundle reaches them until B4 decides the enterprise profile.
