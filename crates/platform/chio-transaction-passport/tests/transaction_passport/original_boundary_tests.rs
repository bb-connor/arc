use super::*;

#[test]
fn transaction_passport_rejects_invalid_evidence_graph_artifact() {
    let evidence_graph_bytes = b"not-json";
    let error = passport_error_for_evidence_graph(evidence_graph_bytes);

    assert!(matches!(
        &error,
        chio_transaction_passport::TransactionPassportError::Input(_)
    ));
    assert!(std::error::Error::source(&error).is_some());
}

// #2054: the runtime-security receipt totality test was removed with the
// runtime-security profile.
