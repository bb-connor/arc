use super::*;

#[test]
fn original_bundle_artifact_count_is_bounded_before_verification() {
    let mut bundle = trust_market_bundle(TrustMarketCase::Valid);
    for index in 0..4096 {
        bundle
            .artifacts
            .insert(format!("unused-{index}"), Vec::new());
    }
    let error =
        verify_trust_market_context(&bundle).test_expect_err("total input count must be bounded");
    assert!(matches!(
        error,
        chio_transaction_passport::TransactionPassportError::EvidenceLimit
    ));
}

// #2054: the auxiliary risk receipt parser test was removed. Its positive
// control needed a trusted signed market receipt, and the D2 discovery
// refusal runs before any receipt is parsed.
